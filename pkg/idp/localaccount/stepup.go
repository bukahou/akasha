package localaccount

import (
	"context"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// clockSkew 交来的认证时刻允许比现在晚多少 (多台机器之间的时钟差)。
const clockSkew = time.Minute

// fresh 认证时刻是否在近期认证的窗口之内。
func (a *Accounts) fresh(at time.Time) bool {
	now := a.now()
	return !at.IsZero() && now.Sub(at) <= a.policy.ReauthWindow && at.Sub(now) <= clockSkew
}

// checkProof 敏感操作的凭证 (应用会话里存着的那份认证结果): 是 userID 的 (userID 为空时不比)、够新、等级够。
// 不满足 → reauth_required, 应用走一遍 StepUp 再来。
func (a *Accounts) checkProof(proof Authentication, userID account.UserID, want AssuranceLevel) error {
	switch {
	case proof.UserID == "" || (userID != "" && proof.UserID != userID):
		return newError(CodeReauthRequired, "凭证不是这个账号的")
	case proof.Level < max(want, AssuranceAAL1):
		return newError(CodeReauthRequired, "凭证的保证等级不够")
	case !a.fresh(proof.At):
		return newError(CodeReauthRequired, "凭证不够新")
	}
	return nil
}

// StepUpRequest 近期认证 / 提升保证等级。
type StepUpRequest struct {
	// Current 应用会话里存着的认证结果
	Current Authentication
	// Want 要到的等级; 零值 = 一级 (只要够新)
	Want AssuranceLevel
}

// reauthOptions 这个账号此刻能用来再认证的方式:
//   - 口令: 开了口令、且账号有认得出的口令;
//   - 邮箱确认码: 开了发码与发信 (此刻可用)、且账号有已验证的邮箱。
func (a *Accounts) reauthOptions(ctx context.Context, userID account.UserID) ([]flow.Option, error) {
	var out []flow.Option
	opt := func(kind MethodKind) flow.Option {
		t := methodTraits[kind]
		return flow.Option{Method: string(kind), Class: t.class, Level: t.level}
	}
	if a.hasher != nil {
		rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
		}
		if passwordhash.Recognized(rec.Hash) {
			out = append(out, opt(MethodPassword))
		}
	}
	if a.codes != nil && a.deliveryReady(ctx) == nil {
		email, err := a.verifiedEmail(ctx, userID)
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
		}
		if email != "" {
			out = append(out, opt(MethodEmailCode))
		}
	}
	return out, nil
}

// offered 这一步可以用哪些方式 (按账号此刻的情况现算)。
func (a *Accounts) offered(ctx context.Context, st flow.State) ([]MethodKind, error) {
	opts, err := a.reauthOptions(ctx, st.UserID)
	if err != nil {
		return nil, err
	}
	var out []MethodKind
	for _, m := range flow.Offer(opts, st.Factors, st.Want) {
		out = append(out, MethodKind(m))
	}
	return out, nil
}

// Begin 开始一次近期认证。交来的认证结果已经够新、等级也够 → 直接 StepDone (原样交回)。
// 否则 StepNeedFactor: Offered 是这个账号此刻能用的方式; 一种都没有 → method_not_allowed。
func (s *StepUpFlows) Begin(ctx context.Context, req StepUpRequest) (*Step, error) {
	a := s.a
	cur := req.Current
	if cur.UserID == "" || req.Want < AssuranceNone || req.Want > AssuranceAAL2 {
		return nil, newError(CodeInvalidRequest, "近期认证要带当前的认证结果与合法的等级")
	}
	user, err := a.cfg.Users.GetLocalUser(ctx, cur.UserID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	want := max(req.Want, AssuranceAAL1)
	if a.fresh(cur.At) && cur.Level >= want {
		done := cur
		return &Step{State: StepDone, Done: &done}, nil
	}
	if a.flows == nil {
		return nil, configErr("近期认证要 Flows")
	}
	st := flow.State{Kind: flow.KindStepUp, UserID: cur.UserID, Want: int(want)}
	offered, err := a.offered(ctx, st)
	if err != nil {
		return nil, err
	}
	if len(offered) == 0 {
		return nil, newError(CodeMethodNotAllowed, "这个账号没有能用来再认证的方式")
	}
	return a.advance(ctx, st, true, func() []MethodKind { return offered })
}

// takeStepUp 取出一条近期认证的流程, 并核对 kind 是这一步可以用的方式 (不是 → 原样放回, method_not_allowed)。
func (a *Accounts) takeStepUp(ctx context.Context, handle string, kind MethodKind) (flow.State, error) {
	st, err := a.takeFlow(ctx, handle, flow.KindStepUp)
	if err != nil {
		return st, err
	}
	offered, err := a.offered(ctx, st)
	if err != nil {
		return st, a.restoreStep(ctx, handle, st, err)
	}
	if !slices.Contains(offered, kind) {
		return st, a.restoreStep(ctx, handle, st, newError(CodeMethodNotAllowed, "这一步不能用这种方式"))
	}
	return st, nil
}

// stepUpPassed 一种方式通过了: 记下因素, 够了就 StepDone (发 stepup.completed), 不够 (要二级) 就接着要下一种。
func (a *Accounts) stepUpPassed(ctx context.Context, st flow.State, f flow.Factor) (*Step, error) {
	st.Factors = append(st.Factors, f)
	var offered []MethodKind
	if flow.Decide(st) == flow.NextFactor {
		var err error
		if offered, err = a.offered(ctx, st); err != nil {
			return nil, err
		}
		if len(offered) == 0 {
			return nil, newError(CodeMethodNotAllowed, "这个账号没有能把等级提上去的方式")
		}
	}
	step, err := a.advance(ctx, st, false, func() []MethodKind { return offered })
	if err == nil && step.State == StepDone {
		a.emit(ctx, audit.Event{Kind: audit.StepUpCompleted, UserID: st.UserID, Method: f.Method})
	}
	return step, err
}

// PasswordStepUp 用口令再认证的一步。
type PasswordStepUp struct {
	// Flow Begin 给的流程句柄
	Flow     string
	Password string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials): 有效时次数计在这台设备上。近期认证不发新的
	Device DeviceCredentials
}

// WithPassword 用口令再认证。口令不对 → invalid_credentials (句柄照旧可用, 计一次流程失败); 与登录共用账号维度的
// 计数, 被锁时口令对也回 throttled; 登录过的设备计在它自己的键上, 别人把账号锁住了也不受影响。
func (s *StepUpFlows) WithPassword(ctx context.Context, req PasswordStepUp) (*Step, error) {
	a := s.a
	handle := req.Flow
	st, err := a.takeStepUp(ctx, handle, MethodPassword)
	if err != nil {
		return nil, err
	}
	if _, _, err := a.reverifyPassword(ctx, st.UserID, req.Password, req.Device); err != nil {
		return nil, a.failIfRejected(ctx, handle, st, err)
	}
	return a.stepUpPassed(ctx, st, factorOf(MethodPassword, a.now()))
}

// SendEmailCode 发一个确认码到账号已验证的邮箱 (用途 confirm_identity)。受发码限量约束; 码在请求之外签发与投递;
// 句柄照旧可用。
func (s *StepUpFlows) SendEmailCode(ctx context.Context, handle string) error {
	a := s.a
	st, err := a.takeStepUp(ctx, handle, MethodEmailCode)
	if err != nil {
		return err
	}
	to, err := a.verifiedEmail(ctx, st.UserID)
	if err != nil {
		return a.restoreStep(ctx, handle, st, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err))
	}
	if err := a.allowSend(ctx, messages.PurposeConfirmIdentity, to); err != nil {
		return a.restoreStep(ctx, handle, st, err)
	}
	a.sendCodeLater(ctx, st.UserID, codeJob{codes: a.codes, purpose: messages.PurposeConfirmIdentity, subject: string(st.UserID), payload: to, to: to, ttl: a.policy.Codes.TTL})
	return a.restoreStep(ctx, handle, st, nil)
}

// EmailCodeStepUp 用邮箱确认码再认证的一步。
type EmailCodeStepUp struct {
	// Flow Begin 给的流程句柄
	Flow string
	// Code SendEmailCode 发到邮箱的那个
	Code string
}

// WithEmailCode 交确认码。码不对、或它发往的已不是账号现在的已验证邮箱 → invalid_code (句柄照旧可用)。邮箱确认码单独只到一级。
func (s *StepUpFlows) WithEmailCode(ctx context.Context, req EmailCodeStepUp) (*Step, error) {
	a := s.a
	handle := req.Flow
	st, err := a.takeStepUp(ctx, handle, MethodEmailCode)
	if err != nil {
		return nil, err
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeConfirmIdentity, string(st.UserID), req.Code)
	if err != nil {
		return nil, a.failIfRejected(ctx, handle, st, err)
	}
	current, err := a.verifiedEmail(ctx, st.UserID)
	if err != nil {
		return nil, a.restoreStep(ctx, handle, st, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err))
	}
	if proof.Payload != current {
		return nil, a.failIfRejected(ctx, handle, st, a.codeAddressMoved(ctx, st.UserID, messages.PurposeConfirmIdentity))
	}
	if err := a.claimCode(ctx, a.codes, proof, st.UserID); err != nil {
		return nil, a.failIfRejected(ctx, handle, st, err)
	}
	return a.stepUpPassed(ctx, st, factorOf(MethodEmailCode, a.now()))
}
