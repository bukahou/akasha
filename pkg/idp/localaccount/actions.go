package localaccount

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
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
}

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

// ResolveAction 完成登录流程里的一项待办; 全部完成之后 StepDone。
//
// 失败 (新口令不过规则、码不对、交的待办不在流程里) 计一次流程的失败, 句柄照旧可用; 失败到了上限流程作废
// (flow_expired, 从登录重新开始)。
func (s *SignInFlows) ResolveAction(ctx context.Context, handle string, r ActionResult) (*Step, error) {
	a := s.a
	st, err := a.takeFlow(ctx, handle, flow.KindSignIn)
	if err != nil {
		return nil, err
	}
	if r.action == "" || (r.password == "" && r.code == "" && containsAction(libraryActions, r.action)) {
		return nil, a.failStep(ctx, handle, st, newError(CodeInvalidRequest, "库自己的待办要交对应的内容 (NewPassword、EmailCode)"))
	}
	next, err := flow.Resolve(st, string(r.action))
	if errors.Is(err, flow.ErrNotPending) {
		return nil, a.failStep(ctx, handle, st, newError(CodeInvalidRequest, "这项待办不在流程里"))
	}
	switch r.action {
	case ActionChangePassword:
		if err := a.resolveNewPassword(ctx, st, r.password); err != nil {
			return nil, a.failIfRejected(ctx, handle, st, err)
		}
	case ActionVerifyEmail:
		if err := a.resolveEmailCode(ctx, st, r.code); err != nil {
			return nil, a.failIfRejected(ctx, handle, st, err)
		}
	}
	return a.advance(ctx, next, false, nil)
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
// 别的错误 (被限、存储故障) 原样放回不计。
func (a *Accounts) failIfRejected(ctx context.Context, handle string, st flow.State, err error) error {
	switch CodeOf(err) {
	case CodeInvalidCredentials, CodePasswordRejected, CodeInvalidCode, CodeEmailTaken:
		return a.failStep(ctx, handle, st, err)
	default:
		return a.restoreStep(ctx, handle, st, err)
	}
}

// resolveNewPassword 「必须改口令」: 新口令过完整的策略, 写入, 吊销这个账号的全部会话并推进纪元
// (有证据表明口令已泄露时就是用这项待办强制改: 拿旧口令登进来的会话要踢掉), 通知本人。
func (a *Accounts) resolveNewPassword(ctx context.Context, st flow.State, plain string) error {
	if a.hasher == nil {
		return configErr("没有配置口令 (Passwords)")
	}
	ids, err := a.listIdentifiers(ctx, st.UserID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	hash, _, err := a.hashNewPassword(ctx, st.UserID, plain, identifierValues(ids))
	if err != nil {
		return err
	}
	at := a.now()
	if err := a.savePassword(ctx, st.UserID, hash, at); err != nil {
		return err
	}
	n, _ := a.kickSessions(ctx, st.UserID, "", at)
	a.emit(ctx, audit.Event{Kind: audit.PasswordChanged, UserID: st.UserID, Count: n, Reason: string(ActionChangePassword)})
	a.notifyUser(ctx, st.UserID, messages.NoticePasswordChanged)
	return nil
}

// SendVerificationCode 登录流程里有「必须验邮箱」这项待办时, 发一个码到要验证的地址: address 为空时是账号现在的邮箱,
// 不为空时是要加上的地址 (账号还没有邮箱)。码在请求之外签发与投递 (失败只发事件); 句柄照旧可用。
// 用户收到后用 ResolveAction(flow, EmailCode(码)) 完成。
func (s *SignInFlows) SendVerificationCode(ctx context.Context, handle, address string) error {
	a := s.a
	st, err := a.takeFlow(ctx, handle, flow.KindSignIn)
	if err != nil {
		return err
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
	to, err := a.addressToVerify(ctx, st, address)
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

// addressToVerify 要验证哪个地址: 给了就用给的 (规范化), 没给就用账号现在的邮箱。
func (a *Accounts) addressToVerify(ctx context.Context, st flow.State, address string) (string, error) {
	if address != "" {
		return normalizeEmail(address)
	}
	ids, err := a.listIdentifiers(ctx, st.UserID)
	if err != nil {
		return "", wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
	}
	for _, id := range ids {
		if id.Kind == IdentifierEmail && id.Value != "" {
			return id.Value, nil
		}
	}
	return "", newError(CodeInvalidRequest, "账号还没有邮箱: 要给出要验证的地址")
}

// resolveEmailCode 「必须验邮箱」: 核对码 (用途 change_email, 主体是用户编号, 码里记着发往的地址), 把那个地址
// 记成已验证, 消费码。地址已被别的账号占用 → email_taken。
func (a *Accounts) resolveEmailCode(ctx context.Context, st flow.State, code string) error {
	if a.codes == nil {
		return configErr("没有配置验证码 (Codes)")
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeChangeEmail, string(st.UserID), code)
	if err != nil {
		return err
	}
	if err := a.cfg.Identifiers.SaveIdentifier(ctx, st.UserID, IdentifierInfo{Kind: IdentifierEmail, Value: proof.Payload, Verified: true}); err != nil {
		if CodeOf(err) == CodeEmailTaken {
			return err
		}
		return wrapError(CodeLookupUnavailable, "写入已验证的邮箱失败", err)
	}
	a.consumeCode(ctx, a.codes, proof, st.UserID)
	return nil
}

// allowSend 发码限量 (地址 → 地址每天 → 来源 → 全站); 被拒 → throttled; 留痕降级。
func (a *Accounts) allowSend(ctx context.Context, purpose messages.Purpose, address string) error {
	d := attempts.AllowSend(ctx, a.cfg.sendCounters(), a.send, string(purpose), address, a.source(ctx), a.now())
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

// consumeCode 业务写入成功之后消费码; 失败只发事件 (写入已经成功, 码在有效期内再用一次也只是再做一遍同样的事)。
func (a *Accounts) consumeCode(ctx context.Context, codes *verification.Codes, proof verification.Proof, userID account.UserID) {
	if err := codes.Consume(ctx, proof); err != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationConsumeFailed, UserID: userID, Reason: proof.Purpose, Detail: err.Error()})
	}
}
