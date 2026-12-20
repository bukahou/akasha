package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// RecoveryStart 申请找回: 码发到这个地址 (它必须是某个账号已验证的邮箱, 否则什么都不发)。
type RecoveryStart struct {
	Address string
	// Challenge 页面交上来的人机验证结果
	Challenge string
}

// Start 申请找回。对外永远成功 (nil), 例外只有与账号无关的几种: 没配发信或此刻不可用 (在任何查找之前判断)、
// 人机验证没过、发码被限 (按地址与来源计数, 对不存在的地址同样计)。
//
// 「地址不是任何账号的已验证邮箱」「账号停用」「存储故障」都返回 nil: 请求路径上只做一次按地址的查找,
// 签发与投递 (以及只在找到时才做的检查) 都在请求之外, 响应与耗时都不泄露这个地址有没有账号。存储故障发事件留痕。
func (r *RecoveryFlows) Start(ctx context.Context, req RecoveryStart) error {
	a := r.a
	if a.codes == nil || a.hasher == nil {
		return configErr("找回要 Codes 与 Passwords")
	}
	if err := a.deliveryReady(ctx); err != nil {
		return err
	}
	if err := a.checkChallenge(ctx, ChallengeRecover, req.Challenge, a.source(ctx), !a.policy.Challenge.SkipRecover); err != nil {
		return err
	}
	address, err := normalizeEmail(req.Address)
	if err != nil {
		return nil
	}
	if err := a.allowSend(ctx, messages.PurposeRecoverPassword, address); err != nil {
		return err
	}
	userID, info, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: address})
	if err != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationSendFailed, Reason: string(messages.PurposeRecoverPassword), Detail: "按地址找人失败: " + err.Error()})
		return nil
	}
	if !found || !info.Verified {
		return nil
	}
	locale := a.locale(ctx)
	a.background(ctx, audit.Event{Kind: audit.VerificationSendFailed, UserID: userID, Reason: string(messages.PurposeRecoverPassword)}, func(ctx context.Context) error {
		if ok, err := a.recoverable(ctx, userID); err != nil || !ok {
			return err
		}
		code, err := a.codes.Issue(ctx, string(messages.PurposeRecoverPassword), string(userID), address)
		if err != nil {
			return err
		}
		return a.deliver(ctx, messages.Message{Purpose: messages.PurposeRecoverPassword, To: address, Code: code, ValidFor: a.policy.Codes.TTL, Locale: locale})
	})
	return nil
}

// recoverable 这个账号能不能找回: 可用, 且 (有口令, 或策略允许只有上游身份的账号加口令 —— 找回等于设一个口令)。
func (a *Accounts) recoverable(ctx context.Context, userID account.UserID) (bool, error) {
	user, err := a.cfg.Users.GetUserByID(ctx, userID)
	if err != nil || !user.Usable() {
		return false, err
	}
	if !a.policy.NoPasswordOnUpstreamAccounts {
		return true, nil
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	return err == nil && passwordhash.Recognized(rec.Hash), err
}

// RecoveryCompletion 完成找回。
type RecoveryCompletion struct {
	// Address 申请找回时的地址 (码发往的地址)
	Address     string
	Code        string
	NewPassword string
}

// Complete 验码并设新口令, 设完直接登录 (以后开了第二因素的账号在这里还要过第二因素)。
//
// 顺序: 只看输入的口令规则 (长度、常用口令表、非法字符; 被拒时不碰码, 也不碰任何存储) → 来源维度已处于退避中 →
// throttled → 按地址找人 (找不到、地址没验证过时拿一个不存在的主体照样查一次码:
// 与码不对同一个回答, 存储调用也一样多) → 验码 (不消费; 码不对计进来源维度) → 码发往的地址仍是这个账号此刻的
// 已验证邮箱 (申请与完成之间地址被换了 → 拒绝) → 账号可用吗 → 口令策略 → 认领码 → 写口令 → 吊销全部会话并推进纪元 →
// 清零这个账号在账号维度上的登录计数 (被锁的人找回之后马上能用新口令登录; 来源维度不清) → 通知 (不可关)。
func (r *RecoveryFlows) Complete(ctx context.Context, req RecoveryCompletion) (*Step, error) {
	a := r.a
	if a.codes == nil || a.hasher == nil {
		return nil, configErr("找回要 Codes 与 Passwords")
	}
	invalid := newError(CodeInvalidCode, "码无效或已过期")
	address, err := normalizeEmail(req.Address)
	if err != nil {
		return nil, invalid
	}
	if err := a.precheckNewPassword(req.NewPassword); err != nil {
		return nil, err
	}
	gate, err := a.openSourceGate(ctx, string(messages.PurposeRecoverPassword))
	if err != nil {
		return nil, err
	}
	userID, info, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: address})
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "按地址找人失败", err)
	}
	subject := noAccountSubject
	if found && info.Verified {
		subject = string(userID)
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeRecoverPassword, subject, req.Code)
	if err != nil {
		return nil, gate.failed(ctx, err)
	}
	if err := gate.settle(ctx, true); err != nil {
		return nil, err
	}
	if proof.Payload != info.Value {
		a.emit(ctx, audit.Event{Kind: audit.RecoveryAddressChanged, UserID: userID})
		return nil, invalid
	}
	user, err := a.cfg.Users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return a.resetPassword(ctx, user, req.NewPassword, req.Address, resetByRecovery, "", func() error {
		return a.claimCode(ctx, a.codes, proof, userID)
	})
}

// markEmailVerified 凭发到 address 的码设口令: address 仍是账号的邮箱而还没验证时记成已验证 (码证明了拿得到这个地址)。
// address 为空、或已不是账号的邮箱时什么都不做。
func (a *Accounts) markEmailVerified(ctx context.Context, userID account.UserID, ids []IdentifierInfo, address string) error {
	if address == "" {
		return nil
	}
	for _, id := range ids {
		if id.Kind == IdentifierEmail && id.Value == address && !id.Verified {
			return a.saveVerifiedEmail(ctx, userID, address)
		}
	}
	return nil
}

// resetKind 凭码重设口令的两条路。
type resetKind int

const (
	resetByRecovery resetKind = iota + 1
	resetBySetupCode
)

// resetPassword 凭码 (找回码、设定码) 设新口令, 两条路共用: 新口令过完整的策略 → claim (认领码; 认领不到 →
// invalid_code, 什么都不写) → (verifyAddress 不为空时) 把那个地址记成已验证 → 写入 →
// 吊销这个账号的全部会话并推进纪元 → 清零账号维度的登录计数 (这个账号的各个标识与这次提交的原文; 来源维度不清) →
// 事件与通知 → 直接登录 (找回记为邮箱验证码; 设定码记为口令, 与注册相同)。
//
// 只有上游身份的账号经找回设口令等于加一种登录方式, Policy.NoPasswordOnUpstreamAccounts 时拒绝; 设定码由管理员发起, 不受它限制。
func (a *Accounts) resetPassword(ctx context.Context, user *account.User, plain, submitted string, kind resetKind, verifyAddress string, claim func() error) (*Step, error) {
	ids, err := a.listIdentifiers(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	hadPassword := passwordhash.Recognized(rec.Hash)
	if kind == resetByRecovery && !hadPassword && a.policy.NoPasswordOnUpstreamAccounts {
		return nil, newError(CodeMethodNotAllowed, "只有上游身份的账号不许加口令")
	}
	hash, advice, err := a.hashNewPassword(ctx, user.ID, plain, identifierValues(ids))
	if err != nil {
		return nil, err
	}
	if err := claim(); err != nil {
		return nil, err
	}
	if err := a.markEmailVerified(ctx, user.ID, ids, verifyAddress); err != nil {
		return nil, err
	}
	at := a.now()
	if err := a.savePassword(ctx, user.ID, hash, at); err != nil {
		return nil, err
	}
	revoked, _ := a.kickSessions(ctx, user.ID, "", at)
	a.resetAccountCounters(ctx, user.ID, ids, submitted)

	method := MethodEmailCode
	if kind == resetByRecovery {
		a.emit(ctx, audit.Event{Kind: audit.PasswordReset, UserID: user.ID, Method: string(MethodEmailCode), Count: revoked})
		a.notifyUser(ctx, user.ID, messages.NoticeRecoveryCompleted)
	} else {
		method = MethodPassword
		a.emit(ctx, audit.Event{Kind: audit.SetupCodeAccepted, UserID: user.ID, Count: revoked})
		notice, kindEvent := messages.NoticePasswordSet, audit.PasswordInitialized
		if hadPassword {
			notice, kindEvent = messages.NoticePasswordChanged, audit.PasswordReset
		}
		a.emit(ctx, audit.Event{Kind: kindEvent, UserID: user.ID})
		a.notifyUser(ctx, user.ID, notice)
	}
	return a.completeSignIn(ctx, user, []flow.Factor{factorOf(method, at)}, false, advice)
}
