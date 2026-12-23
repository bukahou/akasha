package localaccount

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// ActionResult 完成一项待办交上来的东西。用构造函数得到: NewPassword (必须改口令)、EmailCode (必须验邮箱)、
// ActionCompleted (应用自己的待办, 应用做完之后)。
type ActionResult struct {
	action   RequiredAction
	password string
	code     string
	device   DeviceCredentials
}

// WithDevice 带上设备上存着的那段凭据 (见 DeviceCredentials)。这一步走完登录时给出的新一段要用到它: 不带的话, 同一台设备上别的账号的
// 凭据就丢了。
func (r ActionResult) WithDevice(held DeviceCredentials) ActionResult {
	r.device = held
	return r
}

// String 只说是哪一项: 里面有口令、码与设备凭据, 打印时不露出来。
func (r ActionResult) String() string       { return "[" + string(r.action) + "]" }
func (r ActionResult) GoString() string     { return r.String() }
func (r ActionResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// NewPassword 完成 ActionChangePassword: 交新口令 (过完整的口令策略)。
func NewPassword(password string) ActionResult {
	return ActionResult{action: ActionChangePassword, password: password}
}

// EmailCode 完成 ActionVerifyEmail: 交 SignIn.SendVerificationCode 发出去的码。
func EmailCode(code string) ActionResult { return ActionResult{action: ActionVerifyEmail, code: code} }

// ActionCompleted 应用自己的待办 (经 Hooks.RequiredActions 加的) 已经做完。库自己的几种待办不能这样完成。
func ActionCompleted(action RequiredAction) ActionResult { return ActionResult{action: action} }

// libraryActions 库自己完成的待办: 应用不能用 ActionCompleted 跳过它们。
var libraryActions = []RequiredAction{ActionChangePassword, ActionVerifyEmail, ActionEnableSecondFactor}

// ResolveAction 完成登录流程里的一项待办; 全部完成之后 StepDone。账号在流程中途被停用 → account_disabled; 登录之后口令在
// 别处换过或被去掉 → flow_expired (两种都是流程作废、什么都不写; 本人用新口令重新登录)。
//
// 失败 (新口令不过规则、码不对、交的待办不在流程里) 计一次流程的失败, 句柄照旧可用; 失败到了上限流程作废
// (flow_expired, 从登录重新开始)。
func (s *SignInFlows) ResolveAction(ctx context.Context, handle string, r ActionResult) (*Step, error) {
	a := s.a
	st, err := a.takeFlow(ctx, handle, flow.KindSignIn)
	if err != nil {
		return nil, err
	}
	// 中途被停用 (或正在注销) 的账号: 不写口令、不记邮箱, 流程作废
	if err := a.stillUsable(ctx, st); err != nil {
		if CodeOf(err) == CodeAccountDisabled {
			return nil, err
		}
		return nil, a.restoreStep(ctx, handle, st, err)
	}
	// 口令换过 (或被去掉) 的: 凭旧口令走到一半的登录就此作废, 同样什么都不写
	stored, err := a.flowPassword(ctx, st)
	if err != nil {
		return nil, a.failIfRejected(ctx, handle, st, err)
	}
	if r.action == "" || (r.password == "" && r.code == "" && containsAction(libraryActions, r.action)) {
		return nil, a.failStep(ctx, handle, st, newError(CodeInvalidRequest, "库自己的待办要交对应的内容 (NewPassword、EmailCode)"))
	}
	next, err := flow.Resolve(st, string(r.action))
	if errors.Is(err, flow.ErrNotPending) {
		return nil, a.failStep(ctx, handle, st, newError(CodeInvalidRequest, "这项待办不在流程里"))
	}
	var advice *PasswordAdvice
	switch r.action {
	case ActionChangePassword:
		var changed string
		if changed, advice, err = a.resolveNewPassword(ctx, st, stored, r.password); err != nil {
			return nil, a.failIfRejected(ctx, handle, st, err)
		}
		next.PasswordMark = passwordMark(changed) // 本人在这条流程里自己换的: 剩下的待办接着走
	case ActionVerifyEmail:
		if err := a.resolveEmailCode(ctx, st, r.code); err != nil {
			return nil, a.failIfRejected(ctx, handle, st, err)
		}
	}
	step, err := a.advance(ctx, next, false, nil)
	if err != nil {
		return nil, err
	}
	step.Advice = advice
	a.rememberDevice(step, r.device)
	return step, nil
}

func containsAction(list []RequiredAction, a RequiredAction) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// failIfRejected 用户交错了 (口令不对、新口令不过规则、码不对、地址已被占) 计一次流程失败;
// 流程已作废 (口令换过了) 不放回; 别的错误 (被限、存储故障) 原样放回不计。
func (a *Accounts) failIfRejected(ctx context.Context, handle string, st flow.State, err error) error {
	switch CodeOf(err) {
	case CodeInvalidCredentials, CodePasswordRejected, CodeInvalidCode, CodeEmailTaken:
		return a.failStep(ctx, handle, st, err)
	case CodeFlowExpired:
		return err
	default:
		return a.restoreStep(ctx, handle, st, err)
	}
}

// resolveNewPassword 「必须改口令」: 与改口令同一条后半段 (过策略、写入、吊销全部会话并推进纪元、通知)。
// 吊销全部: 拿旧口令登进来的其它会话一并踢掉。口令泄露时不靠这项待办 (见 PasswordRecord.MustChange)。
// 交回和现在相同的口令 → password_rejected (same_as_current): 要改的正是它。stored 是比对时读到的那一份。返回存进去的新哈希。
func (a *Accounts) resolveNewPassword(ctx context.Context, st flow.State, stored PasswordRecord, plain string) (string, *PasswordAdvice, error) {
	if a.hasher == nil {
		return "", nil, configErr("没有配置口令 (Passwords)")
	}
	if err := a.precheckNewPassword(plain); err != nil { // 先于哈希: 太长的不去核对
		return "", nil, err
	}
	same, err := a.verifyPassword(ctx, st.UserID, stored.Hash, plain)
	if err != nil {
		return "", nil, err
	}
	if same.OK {
		return "", nil, rejected([]PasswordProblem{{Field: "password", Problem: ProblemSameAsCurrent}})
	}
	out, hash, err := a.replacePassword(ctx, st.UserID, stored, plain, "")
	if errors.Is(err, errPasswordMoved) {
		return "", nil, a.staleCredential(ctx, st.UserID, staleSignInFlow, newError(CodeFlowExpired, "流程已过期或无效"))
	}
	if err != nil {
		return "", nil, err
	}
	return hash, out.Advice, nil
}

// VerificationCodeRequest 登录流程里要一个验邮箱的码。
type VerificationCodeRequest struct {
	// Flow 停在待办上的登录流程的句柄
	Flow string
	// Address 账号还没有邮箱时, 要加上的地址; 账号已有邮箱时空着
	Address string
}

// SendVerificationCode 登录流程里有「必须验邮箱」这项待办时, 发一个码到要验证的地址: 账号有邮箱时就是它 (Address 要空着,
// 给了别的地址 → invalid_request), 账号还没有邮箱时是 Address。码在请求之外签发与投递 (失败只发事件); 句柄照旧可用。
// 用户收到后用 ResolveAction(flow, EmailCode(码)) 完成。登录之后口令换过 → flow_expired, 不发码 (同 ResolveAction)。
func (s *SignInFlows) SendVerificationCode(ctx context.Context, req VerificationCodeRequest) error {
	a := s.a
	handle := req.Flow
	st, err := a.takeFlow(ctx, handle, flow.KindSignIn)
	if err != nil {
		return err
	}
	if _, err := a.flowPassword(ctx, st); err != nil {
		return a.failIfRejected(ctx, handle, st, err)
	}
	if !containsAction(actionsOf(st), ActionVerifyEmail) {
		return a.restoreStep(ctx, handle, st, newError(CodeInvalidRequest, "这条流程没有「必须验邮箱」这项待办"))
	}
	if a.codes == nil {
		return a.restoreStep(ctx, handle, st, configErr("没有配置验证码 (Codes)"))
	}
	if err := a.deliveryReady(ctx); err != nil {
		return a.restoreStep(ctx, handle, st, err)
	}
	to, err := a.addressToVerify(ctx, st, req.Address)
	if err != nil {
		return a.restoreStep(ctx, handle, st, err)
	}
	if err := a.allowSend(ctx, messages.PurposeChangeEmail, to); err != nil {
		return a.restoreStep(ctx, handle, st, err)
	}
	a.sendCodeLater(ctx, st.UserID, codeJob{codes: a.codes, purpose: messages.PurposeChangeEmail, subject: string(st.UserID), payload: to, to: to, ttl: a.policy.Codes.TTL})
	return a.restoreStep(ctx, handle, st, nil)
}

func actionsOf(st flow.State) []RequiredAction {
	out := make([]RequiredAction, 0, len(st.Pending))
	for _, p := range st.Pending {
		out = append(out, RequiredAction(p))
	}
	return out
}

// addressToVerify 要验证哪个地址: 账号有邮箱时就是它 (不能借这项待办换成别的地址: 换邮箱走 StartEmailChange);
// 账号还没有邮箱时用给的地址 (规范化)。
func (a *Accounts) addressToVerify(ctx context.Context, st flow.State, address string) (string, error) {
	ids, err := a.listIdentifiers(ctx, st.UserID)
	if err != nil {
		return "", wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
	}
	if current := emailAmong(ids); current != "" {
		if address != "" {
			return "", newError(CodeInvalidRequest, "账号已有邮箱: 验证它, 换邮箱走 StartEmailChange")
		}
		return current, nil
	}
	if address == "" {
		return "", newError(CodeInvalidRequest, "账号还没有邮箱: 要给出要验证的地址")
	}
	return normalizeEmail(address)
}

// emailAmong 账号的邮箱 (验证过的优先); 没有时为空串。
func emailAmong(ids []IdentifierInfo) string {
	var unverified string
	for _, id := range ids {
		switch {
		case id.Kind != IdentifierEmail || id.Value == "":
		case id.Verified:
			return id.Value
		default:
			unverified = id.Value
		}
	}
	return unverified
}

// codeAddressMoved 码是对的, 但它发往的地址已经不是账号现在的邮箱: 码作废, 对外与码不对同一个回答。
func (a *Accounts) codeAddressMoved(ctx context.Context, userID account.UserID, purpose messages.Purpose) error {
	a.emit(ctx, audit.Event{Kind: audit.VerificationCodeMismatch, UserID: userID, Reason: string(purpose), Detail: "码发往的地址已不是账号现在的邮箱"})
	return newError(CodeInvalidCode, "码无效或已过期")
}

// resolveEmailCode 「必须验邮箱」: 核对码 (用途 change_email, 主体是用户编号, 码里记着发往的地址) → 发码之后账号有了别的邮箱 →
// 码作废 (这项待办只验证, 不换邮箱: 换邮箱要通知旧地址) → 地址已属别的账号 → email_taken → 认领码 → 把那个地址记成已验证。
func (a *Accounts) resolveEmailCode(ctx context.Context, st flow.State, code string) error {
	if a.codes == nil {
		return configErr("没有配置验证码 (Codes)")
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeChangeEmail, string(st.UserID), code)
	if err != nil {
		return err
	}
	ids, err := a.listIdentifiers(ctx, st.UserID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
	}
	if current := emailAmong(ids); current != "" && current != proof.Payload {
		return a.codeAddressMoved(ctx, st.UserID, messages.PurposeChangeEmail)
	}
	if err := a.emailFree(ctx, st.UserID, proof.Payload); err != nil {
		return err
	}
	if err := a.claimCode(ctx, a.codes, proof, st.UserID); err != nil {
		return err
	}
	return a.saveVerifiedEmail(ctx, st.UserID, proof.Payload)
}

// allowSend 发码限量 (地址 → 地址每天 → 来源 → 全站); 被拒 → throttled; 留痕降级。地址按小写计: 邮箱服务大多不分大小写,
// 换着大小写写同一个邮箱不能得到新的名额。
func (a *Accounts) allowSend(ctx context.Context, purpose messages.Purpose, address string) error {
	return a.countSend(ctx, a.send, purpose, strings.ToLower(address))
}

// allowSendOnDevice 带着签给 userID 的有效设备凭据: 名额 (次数、间隔、每天合计) 与按地址的相同, 但这台设备单独一份; 不看来源; 全站的照样计。
//
// 另按账号每天合计一份: 登录成功不限次, 每登录一次就是一份新凭据、一份新的设备名额, 只按设备算的话, 一个账号就能用光全站的,
// 知道口令的人也能给本人不停寄信。没有这个账号有效凭据的人走不到这里, 用不掉它。
func (a *Accounts) allowSendOnDevice(ctx context.Context, purpose messages.Purpose, c device.Credential, userID account.UserID) error {
	limits := a.send
	limits.PerSource = attempts.Window{}
	limits.AccountKey = accountKey(userID)
	return a.countSend(ctx, limits, purpose, deviceKey(c))
}

// countSend 找回每天的名额单独算: 与别的用途合计的话, 别人拿这个邮箱去注册几次就用光了, 本人申请不到找回, 信箱里也没有链接。
func (a *Accounts) countSend(ctx context.Context, limits attempts.SendLimits, purpose messages.Purpose, address string) error {
	limits.OwnDaily = purpose == messages.PurposeRecoverPassword
	d := attempts.AllowSend(ctx, a.cfg.sendCounters(), limits, string(purpose), address, a.source(ctx), a.now())
	a.emitSendDegraded(ctx, d)
	if d.Allowed {
		return nil
	}
	dim := publicDimension(d.Dimension)
	a.emit(ctx, audit.Event{Kind: audit.VerificationThrottled, Reason: string(purpose), Dimension: string(dim)})
	return throttledError("发码太频繁", dim, d.RetryAfter)
}

// verifyCode 核对一个码 (不消费): 无效 → invalid_code, 并按内部原因发事件。
func (a *Accounts) verifyCode(ctx context.Context, codes *verification.Codes, purpose messages.Purpose, subject, code string) (verification.Proof, error) {
	proof, err := codes.Verify(ctx, string(purpose), subject, code)
	var invalid *verification.InvalidError
	switch {
	case errors.As(err, &invalid):
		switch invalid.Reason {
		case verification.ReasonMismatch:
			a.emit(ctx, audit.Event{Kind: audit.VerificationCodeMismatch, Reason: string(purpose)})
		case verification.ReasonExhausted:
			a.emit(ctx, audit.Event{Kind: audit.VerificationExhausted, Reason: string(purpose)})
		}
		if invalid.CountErr != nil {
			a.emit(ctx, audit.Event{Kind: audit.VerificationThrottleUnavailable, Reason: string(purpose), Detail: invalid.CountErr.Error()})
		}
		return proof, newError(CodeInvalidCode, "码无效或已过期")
	case err != nil:
		return proof, wrapError(CodeLookupUnavailable, "读取码失败", err)
	}
	if proof.CountErr != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationThrottleUnavailable, Reason: string(purpose), Detail: proof.CountErr.Error()})
	}
	return proof, nil
}

// claimCode 认领一个核对过的码 (一次性消费), 在业务写入之前调: 认领成功才写。认领不到 (并发的另一方先用掉了) →
// invalid_code, 什么都不写; 存储出错 → lookup_unavailable。写入在认领之后失败时码已作废, 本人重新申请。
func (a *Accounts) claimCode(ctx context.Context, codes *verification.Codes, proof verification.Proof, userID account.UserID) error {
	resetErr, err := codes.Consume(ctx, proof)
	if err != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationConsumeFailed, UserID: userID, Reason: proof.Purpose, Detail: err.Error()})
		if errors.Is(err, verification.ErrAlreadyConsumed) {
			return newError(CodeInvalidCode, "码无效或已过期")
		}
		return wrapError(CodeLookupUnavailable, "认领码失败", err)
	}
	if resetErr != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationThrottleUnavailable, UserID: userID, Reason: proof.Purpose, Detail: resetErr.Error()})
	}
	return nil
}
