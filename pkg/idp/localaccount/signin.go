package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
)

// PasswordSignIn 一次口令登录。
type PasswordSignIn struct {
	// Identifier 登录名 (用户名或邮箱, 按 Policy.Identifiers), 交原文。用户名按原文与规范写法 (小写) 都找一遍, 邮箱先把域名换成
	// 存进去时的写法 (小写、xn--): 照注册时的写法一定找得到。账号维度按原文与规范写法计, 另计找到的账号的存值 (或大小写折叠
	// 之后的键)
	Identifier string
	Password   string
	// Challenge 页面交上来的人机验证结果 (只在要求时核对, 见 Policy.Challenge.SignIn)
	Challenge string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials)
	Device DeviceCredentials
}

// WithPassword 口令登录。
//
// 顺序: 人机验证 (要求时) → 按登录名找人、列出它的标识、读口令 (找不到也用空编号各调一次) → 设备凭据是签给这个账号的吗 →
// 读计数 (来源维度; 账号维度按提交的原文与另外的键, 见 signInLookup。凭据有效时只看这台设备自己的键, 见 countingFor) → 唯一一次口令校验 (用户不存在、没有口令、存的值认不出时照样做满等量的工作) →
// 结算计数 (按各键里最严的) → 被限 / 凭据无效 → 账号可用吗 → 升级哈希 → 待办 → (没有待办时) 再比对一次口令: 核对期间
// 换过或被去掉了 → 与口令不对同一个回答。
//
// 对外: 「登录名不存在」「口令不对」「账号没有口令」都是 invalid_credentials, 耗时相同; 被限 (任一维度处于退避中)
// 是 throttled + RetryAfter (取整到分钟) + Dimension —— 账号维度被限时口令对也拒绝 (Policy.Login), 且回答之前同样
// 做完了哈希; 不存在的登录名同样会被计数与限住, 所以「被限」不泄露账号是否存在。账号停用只在口令对了之后才报
// (account_disabled)。没有待办时一次调用就是 StepDone。
//
// 设备凭据无效与没带, 回答与存储往返都相同 (看不出账号在不在); 只有一处次序不同: 来源的次数多到要人机验证、又带着形状对的
// 凭据时, 先找人、再决定要不要验 —— 登录过的设备不因为同一出口的别人输错得多而被要求。
func (s *SignInFlows) WithPassword(ctx context.Context, req PasswordSignIn) (*Step, error) {
	a := s.a
	if a.hasher == nil {
		return nil, configErr("没有配置口令登录 (Passwords)")
	}
	source := a.source(ctx)
	required := a.signInChallengeRequired(ctx, source)
	postponed := required && a.policy.Challenge.SignIn != ChallengeSignInAlways && a.plausibleDevice(req.Device)
	if err := a.checkChallenge(ctx, ChallengeSignIn, req.Challenge, source, required && !postponed); err != nil {
		return nil, err
	}
	userID, rec, keys, err := a.signInLookup(ctx, req.Identifier)
	if err != nil {
		return nil, err
	}
	known, onKnownDevice := a.knownDevice(req.Device, userID, rec.ChangedAt)
	if err := a.checkChallenge(ctx, ChallengeSignIn, req.Challenge, source, postponed && !onKnownDevice); err != nil {
		return nil, err
	}
	now := a.now()
	count := a.countingFor(keys, source)
	if onKnownDevice {
		count = a.countingOnDevice(known)
	}
	pre := a.preSignIn(ctx, count, now)
	verdict, err := a.verifyPassword(ctx, userID, rec.Hash, req.Password)
	if err != nil {
		return nil, err
	}
	ok := userID != "" && verdict.OK
	res := a.settleSignIn(ctx, pre, count, ok, now)
	a.emitLoginDegraded(ctx, userID, source, res.SourceSkipped, res.StoreErrs)

	ev := audit.Event{UserID: userID, Method: string(MethodPassword), Attempted: attemptedName(req.Identifier), Source: source}
	switch res.Verdict {
	case attempts.VerdictThrottled:
		dim := publicDimension(res.Dimension)
		ev.Kind, ev.Dimension = audit.LoginLocked, string(dim)
		if dim == DimensionSource {
			ev.Kind = audit.LoginIPBlocked
		}
		if onKnownDevice {
			ev.Detail = detailOnKnownDevice
		}
		a.emit(ctx, ev)
		return nil, throttledError("连续失败次数过多, 暂时锁定", dim, res.RetryAfter)
	case attempts.VerdictAllowed:
	default:
		ev.Kind = audit.LoginDenied
		a.emit(ctx, ev)
		return nil, newError(CodeInvalidCredentials, "凭据无效")
	}

	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		ev.Kind, ev.Reason = audit.LoginDenied, string(CodeAccountDisabled)
		a.emit(ctx, ev)
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	stored := rec.Hash
	if verdict.Rehash {
		stored = a.rehash(ctx, userID, rec, req.Password)
	}
	// 提交的登录名原文只进失败与被限的事件
	ev.Kind, ev.Attempted = audit.LoginAllowed, ""
	a.emit(ctx, ev)
	return a.completeSignIn(ctx, passedSignIn{user: user, factors: []flow.Factor{factorOf(MethodPassword, now)}, passwordHash: stored, mustChange: rec.MustChange, device: req.Device})
}

// detailOnKnownDevice 被限的是登录过的那台设备自己的计数, 不是这个账号 (login.locked 的 Detail)。
const detailOnKnownDevice = "计在登录过的设备上"

// rehash 登录成功时把存量哈希 (bcrypt、参数旧了的 argon2id) 换成当前的: 用这次的明文重算, 只在存的仍是这次核对过的
// 那一个哈希时写 (MustChange、修改时刻不动: 不是改口令)。这期间口令被改了 / 去掉了 → 不写 (旧口令不能被写回去),
// 发 password.rehash_failed (Reason = password_changed), 这次登录也随之不成立 (见 signInPassword)。
// 存储或哈希失败只发事件, 不挡登录 (下次登录再试)。
// 返回这次登录凭的那份口令现在的哈希: 换成了是新的 (同一个人同时登录两次、另一次先换成了的也是), 没换是原来的。
func (a *Accounts) rehash(ctx context.Context, userID account.UserID, rec PasswordRecord, plain string) string {
	hash, err := a.hasher.Hash(ctx, plain)
	upgraded := false
	if err == nil {
		upgraded, err = a.cfg.Passwords.UpgradePasswordHash(ctx, userID, rec.Hash, hash)
	}
	switch {
	case err != nil:
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashFailed, UserID: userID, Detail: err.Error()})
	case !upgraded:
		if current, ok := a.upgradedElsewhere(ctx, userID, plain); ok {
			return current
		}
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashFailed, UserID: userID, Reason: reasonPasswordChanged})
	default:
		a.emit(ctx, audit.Event{Kind: audit.PasswordRehashed, UserID: userID})
		return hash
	}
	return rec.Hash
}

// upgradedElsewhere 就地升级没写时, 存着的那份与这次提交的口令对得上吗: 对得上 = 口令没换, 是同时的另一次登录先升级了。
func (a *Accounts) upgradedElsewhere(ctx context.Context, userID account.UserID, plain string) (string, bool) {
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return "", false
	}
	v, err := a.hasher.Verify(ctx, rec.Hash, plain)
	return rec.Hash, err == nil && v.OK
}

// reasonPasswordChanged 就地升级没写: 校验之后口令已被改了或去掉了。
const reasonPasswordChanged = "password_changed"
