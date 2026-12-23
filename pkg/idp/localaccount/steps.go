package localaccount

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
)

// 流程的公共部分: 认证通过之后算待办、决定下一步、建或接着走一条流程。

// pendingActions 登录的认证通过之后的待办, 来自三处: 口令记录的 MustChange、Policy.RequireVerifiedEmail、
// 应用的 Hooks.RequiredActions (拿到的是到此为止的认证结果)。
func (a *Accounts) pendingActions(ctx context.Context, user *account.User, factors []flow.Factor, mustChange bool) ([]string, error) {
	var out []string
	add := func(act RequiredAction) {
		if act != "" && !slices.Contains(out, string(act)) {
			out = append(out, string(act))
		}
	}
	if mustChange {
		add(ActionChangePassword)
	}
	if a.policy.RequireVerifiedEmail {
		email, err := a.verifiedEmail(ctx, user.ID)
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
		}
		if email == "" {
			add(ActionVerifyEmail)
		}
	}
	if hook := a.cfg.Hooks.RequiredActions; hook != nil {
		res, err := flow.Complete(flow.State{UserID: user.ID, Factors: factors})
		if err != nil {
			return nil, wrapError(CodeMisconfigured, "认证结果不完整", err)
		}
		acts, err := hook(ctx, user, *authenticationOf(res))
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "应用的待办钩子出错", err)
		}
		for _, act := range acts {
			if !a.completable(act) {
				return nil, configErr("Hooks.RequiredActions 交回了 %q, 现在的配置与版本完成不了它", act)
			}
			add(act)
		}
	}
	return out, nil
}

// completable 这项待办做不做得完: 应用自己的由应用做; 库自己的要有对应的配置, 第二因素这个版本还没有。
func (a *Accounts) completable(act RequiredAction) bool {
	switch act {
	case ActionChangePassword:
		return a.hasher != nil
	case ActionVerifyEmail:
		return a.codes != nil && a.cfg.Messages != nil && a.cfg.Identifiers != nil
	case ActionEnableSecondFactor:
		return false
	default:
		return true
	}
}

// passedSignIn 登录的认证通过之后得到的。
type passedSignIn struct {
	user    *account.User
	factors []flow.Factor
	// passwordHash 此刻存着的口令哈希 (空 = 没有口令): 登录时就地升级过的是升级之后的那一份, 刚设的是新的那一份。
	// 流程记下它的指纹, 之后口令一换就作废 (见 flowPassword)
	passwordHash string
	mustChange   bool
	advice       *PasswordAdvice
	// device 这次请求带来的设备凭据 (走完时换新)
	device DeviceCredentials
}

// completeSignIn 登录的认证通过之后: 有待办就建一条登录流程 (StepNeedAction), 没有就直接完成。
func (a *Accounts) completeSignIn(ctx context.Context, p passedSignIn) (*Step, error) {
	pending, err := a.pendingActions(ctx, p.user, p.factors, p.mustChange)
	if err != nil {
		return nil, err
	}
	st := flow.State{Kind: flow.KindSignIn, UserID: p.user.ID, PasswordMark: passwordMark(p.passwordHash), Factors: p.factors, Pending: pending}
	step, err := a.advance(ctx, st, true, nil)
	if err != nil {
		return nil, err
	}
	step.Advice = p.advice
	a.rememberDevice(step, p.device)
	return step, nil
}

// advance 按「先够等级、再清待办」决定下一步: 走完 → StepDone; 还有待办 → StepNeedAction; 等级不够 → StepNeedFactor
// (offered 给出这一步可用的方式)。start 为 true 时新建流程, 否则接着走 (换新句柄、有效期不延长)。
func (a *Accounts) advance(ctx context.Context, st flow.State, start bool, offered func() []MethodKind) (*Step, error) {
	next := flow.Decide(st)
	if next == flow.NextDone {
		// 流程的有效期里账号可能被停用了 (封禁): 交出认证结果之前再核对一次, 应用据它建会话
		if err := a.stillUsable(ctx, st); err != nil {
			return nil, err
		}
		// 同样再比对一次口令: 核对过之后隔着一次哈希 (或几项待办), 这期间口令可能换过
		check := a.flowPassword
		if start {
			check = a.signInPassword
		}
		if _, err := check(ctx, st); err != nil {
			return nil, err
		}
		res, err := flow.Complete(st)
		if err != nil {
			return nil, wrapError(CodeMisconfigured, "流程状态不一致", err)
		}
		done := authenticationOf(res)
		if a.comparesPassword(st) {
			done.passwordMark = &st.PasswordMark
		}
		return &Step{State: StepDone, Done: done}, nil
	}
	if a.flows == nil {
		// 只有口令记录的 MustChange 会走到这里 (别的待办在构造时就要求了 Flows): 数据里有待办, 配置却接不住
		return nil, configErr("账号有待办 (%s), 但没有配置 Flows", strings.Join(st.Pending, ", "))
	}
	var handle string
	var err error
	if start {
		handle, err = a.flows.Start(ctx, st)
	} else {
		handle, err = a.flows.Continue(ctx, st)
	}
	if err != nil {
		return nil, a.flowError(ctx, st.UserID, err)
	}
	step := &Step{Flow: handle}
	if next == flow.NextAction {
		step.State = StepNeedAction
		for _, p := range st.Pending {
			step.Actions = append(step.Actions, RequiredAction(p))
		}
		if st.Kind == flow.KindSignIn {
			a.emit(ctx, audit.Event{Kind: audit.SignInActionRequired, UserID: st.UserID, Reason: strings.Join(st.Pending, ",")})
		}
		return step, nil
	}
	step.State = StepNeedFactor
	if offered != nil {
		step.Offered = offered()
	}
	return step, nil
}

// stillUsable 流程走到这一步, 账号还能不能用: 查不了 → lookup_unavailable; 不可用 (或已不存在) → account_disabled。
func (a *Accounts) stillUsable(ctx context.Context, st flow.State) error {
	user, err := a.cfg.Users.GetLocalUser(ctx, st.UserID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		if st.Kind == flow.KindSignIn {
			a.emit(ctx, audit.Event{Kind: audit.LoginDenied, UserID: st.UserID, Reason: string(CodeAccountDisabled)})
		}
		return newError(CodeAccountDisabled, "账号不可用")
	}
	return nil
}

// comparesPassword 这条流程要不要随口令作废: 只有登录的要, 没配口令的应用不比。
func (a *Accounts) comparesPassword(st flow.State) bool {
	return st.Kind == flow.KindSignIn && a.hasher != nil
}

// flowPassword 登录的流程走到这一步, 口令还是不是建流程时的那一份: 是 → 返回存着的记录; 换过了或去掉了 → flow_expired,
// 流程作废 (调用方不放回句柄); 查不了 → lookup_unavailable。
func (a *Accounts) flowPassword(ctx context.Context, st flow.State) (PasswordRecord, error) {
	if !a.comparesPassword(st) {
		return PasswordRecord{}, nil
	}
	return a.samePassword(ctx, st.UserID, st.PasswordMark, staleSignInFlow, newError(CodeFlowExpired, "流程已过期或无效"))
}

// signInPassword 没有待办、一次就走完的登录, 交出结果之前的同一个比对: 换过了与口令不对同一个回答。
func (a *Accounts) signInPassword(ctx context.Context, st flow.State) (PasswordRecord, error) {
	if !a.comparesPassword(st) {
		return PasswordRecord{}, nil
	}
	return a.samePassword(ctx, st.UserID, st.PasswordMark, staleSignIn, newError(CodeInvalidCredentials, "凭据无效"))
}

// flowError 流程状态机的错误 → 对外的错误。
func (a *Accounts) flowError(ctx context.Context, userID account.UserID, err error) error {
	switch {
	case errors.Is(err, flow.ErrTooManyFailures):
		a.emit(ctx, audit.Event{Kind: audit.FlowExhausted, UserID: userID})
		return newError(CodeFlowExpired, "这条流程失败次数过多, 已作废")
	case errors.Is(err, flow.ErrExpired):
		return newError(CodeFlowExpired, "流程已过期或无效")
	case errors.Is(err, flow.ErrStore):
		return wrapError(CodeLookupUnavailable, "流程存储失败", err)
	default:
		return wrapError(CodeMisconfigured, "流程状态不一致", err)
	}
}

// takeFlow 取出一条流程 (没配 Flows → misconfigured; 句柄无效 → flow_expired)。
func (a *Accounts) takeFlow(ctx context.Context, handle string, kind flow.Kind) (flow.State, error) {
	if a.flows == nil {
		return flow.State{}, configErr("没有配置 Flows")
	}
	st, err := a.flows.Take(ctx, handle, kind)
	if err != nil {
		return st, a.flowError(ctx, "", err)
	}
	return st, nil
}

// failStep 这一步没过 (口令、码不对): 流程计一次失败并以同一个句柄放回; 到了上限就作废 (返回 flow_expired)。
// 否则返回 cause。
func (a *Accounts) failStep(ctx context.Context, handle string, st flow.State, cause error) error {
	if err := a.flows.Fail(ctx, handle, st); err != nil {
		return a.flowError(ctx, st.UserID, err)
	}
	return cause
}

// restoreStep 这一步没有往前走 (只是发了码、或请求本身不对): 原样放回, 句柄照旧可用。放不回时返回那个错误, 否则 cause。
func (a *Accounts) restoreStep(ctx context.Context, handle string, st flow.State, cause error) error {
	if err := a.flows.Restore(ctx, handle, st); err != nil {
		return a.flowError(ctx, st.UserID, err)
	}
	return cause
}
