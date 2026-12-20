package localaccount

import (
	"context"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
)

// PasswordSignIn 一次口令登录。
type PasswordSignIn struct {
	// Identifier 登录名 (用户名或邮箱, 按 Policy.Identifiers)。原文, 不做规范化: 计数的键与查找都用它
	// (比较规则由应用的表定)
	Identifier string
	Password   string
	// Challenge 页面交上来的人机验证结果 (只在要求时核对, 见 Policy.Challenge.SignIn)
	Challenge string
}

// WithPassword 口令登录。
//
// 顺序: 人机验证 (要求时) → 读两维的计数 → 按登录名找人、读口令 (找不到也用空编号读一次) → 唯一一次口令校验 (用户不存在、没有口令、
// 存的值认不出时照样做满等量的工作) → 结算计数 → 被限 / 凭据无效 → 账号可用吗 → 升级哈希 → 待办。
//
// 对外: 「登录名不存在」「口令不对」「账号没有口令」都是 invalid_credentials, 耗时相同; 被限 (任一维度处于退避中)
// 是 throttled + RetryAfter (取整到分钟) + Dimension —— 账号维度被限时口令对也拒绝 (Policy.Login), 且回答之前同样
// 做完了哈希; 不存在的登录名同样会被计数与限住, 所以「被限」不泄露账号是否存在。账号停用只在口令对了之后才报
// (account_disabled)。没有待办时一次调用就是 StepDone。
func (s *SignInFlows) WithPassword(ctx context.Context, req PasswordSignIn) (*Step, error) {
	a := s.a
	if a.hasher == nil {
		return nil, configErr("没有配置口令登录 (Passwords)")
	}
	source := a.source(ctx)
	if err := a.checkChallenge(ctx, ChallengeSignIn, req.Challenge, source, a.signInChallengeRequired(ctx, source)); err != nil {
		return nil, err
	}
	now := a.now()
	pre := a.login.Pre(ctx, a.cfg.LoginCounters, req.Identifier, source, now)

	var userID account.UserID
	var rec PasswordRecord
	if req.Identifier != "" {
		id, _, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, a.identifierFor(req.Identifier))
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "按登录名找人失败", err)
		}
		if found {
			userID = id
		}
		// 找不到时用空编号照样读一次 (得到空记录): 请求路径上的调用次数不随账号在不在而变
		if rec, err = a.cfg.Passwords.LoadPassword(ctx, userID); err != nil {
			return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
		}
		if !found {
			rec = PasswordRecord{}
		}
	}
	verdict, err := a.verifyPassword(ctx, userID, rec.Hash, req.Password)
	if err != nil {
		return nil, err
	}
	ok := userID != "" && verdict.OK
	res := a.login.Settle(ctx, a.cfg.LoginCounters, pre, req.Identifier, source, ok, now)
	a.emitLoginDegraded(ctx, userID, source, res.SourceSkipped, res.StoreErrs)

	ev := audit.Event{UserID: userID, Method: string(MethodPassword), Attempted: attemptedName(req.Identifier), Source: source}
	switch res.Verdict {
	case attempts.VerdictThrottled:
		dim := publicDimension(res.Dimension)
		ev.Kind, ev.Dimension = audit.LoginLocked, string(dim)
		if dim == DimensionSource {
			ev.Kind = audit.LoginIPBlocked
		}
		a.emit(ctx, ev)
		return nil, throttledError("连续失败次数过多, 暂时锁定", dim, res.RetryAfter)
	case attempts.VerdictAllowed:
	default:
		ev.Kind = audit.LoginDenied
		a.emit(ctx, ev)
		return nil, newError(CodeInvalidCredentials, "凭据无效")
	}

	user, err := a.cfg.Users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		ev.Kind, ev.Reason = audit.LoginDenied, string(CodeAccountDisabled)
		a.emit(ctx, ev)
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	if verdict.Rehash {
		a.rehash(ctx, userID, rec, req.Password)
	}
	// 提交的登录名原文只进失败与被限的事件
	ev.Kind, ev.Attempted = audit.LoginAllowed, ""
	a.emit(ctx, ev)
	return a.completeSignIn(ctx, user, []flow.Factor{factorOf(MethodPassword, now)}, rec.MustChange, nil)
}

// rehash 登录成功时把存量哈希 (bcrypt、参数旧了的 argon2id) 换成当前的: 用这次的明文重算, 只在存的仍是这次核对过的
// 那一个哈希时写 (MustChange、修改时刻不动: 不是改口令)。这期间口令被改了 / 去掉了 → 不写 (旧口令不能被写回去),
// 发 password.rehash_failed (Reason = password_changed)。失败只发事件, 不挡登录 (下次登录再试)。
func (a *Accounts) rehash(ctx context.Context, userID account.UserID, rec PasswordRecord, plain string) {
	hash, err := a.hasher.Hash(ctx, plain)
	upgraded := false
	if err == nil {
		upgraded, err = a.cfg.Passwords.UpgradePasswordHash(ctx, userID, rec.Hash, hash)
	}
	switch {
	case err != nil:
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashFailed, UserID: userID, Detail: err.Error()})
	case !upgraded:
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashFailed, UserID: userID, Reason: reasonPasswordChanged})
	default:
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashed, UserID: userID})
	}
}

// reasonPasswordChanged 就地升级没写: 校验之后口令已被改了或去掉了。
const reasonPasswordChanged = "password_changed"

// UpstreamSignIn 上游 (第三方) 登录成功之后汇入同一条流程: 应用 (或 Engine 的钩子) 已经验完上游的令牌、
// 找到了对应的账号。
type UpstreamSignIn struct {
	UserID   account.UserID
	Provider string
	// Subject 上游给的用户编号 (验完的令牌里的 sub): 库核对 (Provider, Subject) 绑在 UserID 这个账号上
	// (配了 Config.Identities 时; 近期认证一律核对), 不只看 provider —— 偷到会话的人用自己的上游账号再认证过不了
	Subject string
	// At 这次上游认证完成的时刻 (应用验完上游令牌的时刻, 不是上游会话最初登录的时刻); 零值 = 现在
	At time.Time
	// AMR 上游给的 amr (RFC 8176), 原样转述; 含 "mfa" 时到二级
	AMR []string
}

// WithUpstream 上游登录汇入: (配了 Identities 时) 核对这个上游身份绑在这个账号上 → 查账号可用 → 算待办 (必须验邮箱、
// 应用的待办; 口令的「必须改」只管口令登录), 与口令登录同一个出口。上游身份不属于这个账号 → invalid_credentials。
// 不发登录事件 (上游一侧已经有了自己的事件)。
func (s *SignInFlows) WithUpstream(ctx context.Context, req UpstreamSignIn) (*Step, error) {
	a := s.a
	if req.UserID == "" || req.Provider == "" || req.Subject == "" {
		return nil, newError(CodeInvalidRequest, "上游登录要带用户编号、上游名与上游编号")
	}
	if a.cfg.Identities != nil {
		bound, err := a.upstreamBound(ctx, req)
		if err != nil {
			return nil, err
		}
		if !bound {
			return nil, newError(CodeInvalidCredentials, "这个上游身份不属于这个账号")
		}
	}
	user, err := a.cfg.Users.GetUserByID(ctx, req.UserID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	at := req.At
	if at.IsZero() {
		at = a.now()
	}
	return a.completeSignIn(ctx, user, []flow.Factor{upstreamFactor(req.AMR, at)}, false, nil)
}

// upstreamBound (Provider, Subject) 是不是绑在 UserID 这个账号上。
func (a *Accounts) upstreamBound(ctx context.Context, req UpstreamSignIn) (bool, error) {
	ids, err := a.cfg.Identities.ListIdentities(ctx, req.UserID)
	if err != nil {
		return false, wrapError(CodeLookupUnavailable, "读取上游身份失败", err)
	}
	return slices.ContainsFunc(ids, func(fi account.FederatedIdentity) bool {
		return fi.Provider == req.Provider && fi.Subject == req.Subject
	}), nil
}
