package localaccount

import (
	"context"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
)

// verifyPassword 口令校验唯一的调用点: 每个请求最多到这里一次, 用户不存在、没有口令、存的值认不出时传空串或原值,
// 由 Hasher 做满等量的工作并判不对。错误只有两种, 都与凭据无关: 哈希排队超时 (被限) 与 ctx 结束。
func (a *Accounts) verifyPassword(ctx context.Context, userID account.UserID, stored, plain string) (passwordhash.Verdict, error) {
	v, err := a.hasher.Verify(ctx, stored, plain)
	if err != nil {
		return v, a.hashError(ctx, userID, err)
	}
	return v, nil
}

// hashError 口令哈希的错误 → 对外的错误: 排队超时是「被限」(并发事件), 其余 (ctx 结束) 包成 lookup_unavailable。
func (a *Accounts) hashError(ctx context.Context, userID account.UserID, err error) error {
	if errors.Is(err, passwordhash.ErrBusy) {
		a.emit(ctx, audit.Event{Kind: audit.PasswordHashBusy, UserID: userID})
		e := newError(CodeThrottled, "口令哈希排队超时")
		e.Dimension = DimensionGlobal
		return e
	}
	return wrapError(CodeLookupUnavailable, "口令哈希没有完成", err)
}

// throttledError 被限: RetryAfter 取整到分钟给人看。
func throttledError(msg string, dim Dimension, wait time.Duration) *Error {
	e := newError(CodeThrottled, msg)
	e.Dimension, e.RetryAfter = dim, attempts.RoundUpToMinute(wait)
	return e
}

// reverifyPassword 已登录的人再交一次口令 (近期认证、改口令)。与登录共用账号维度的计数 (accountCounterKeys:
// 这个账号能用来登录的每个标识), 被锁时口令对也拒绝 (策略), 先做完等量的哈希; 不看来源维度 (它挡的是
// 「一个来源撞很多账号」, 这里的人已经认证过)。错误: invalid_credentials、throttled、lookup_unavailable。
func (a *Accounts) reverifyPassword(ctx context.Context, userID account.UserID, plain string) (PasswordRecord, passwordhash.Verdict, error) {
	ids, err := a.listIdentifiers(ctx, userID)
	if err != nil {
		return PasswordRecord{}, passwordhash.Verdict{}, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return PasswordRecord{}, passwordhash.Verdict{}, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	keys := accountCounterKeys(a.policy, userID, ids)
	rules := a.login
	rules.SourceOff = true
	now := a.now()
	var pre attempts.LoginPre
	for _, k := range keys {
		p := rules.Pre(ctx, a.cfg.LoginCounters, k, "", now)
		if p.AccountBlocked {
			pre.AccountBlocked, pre.AccountRetryAfter = true, max(pre.AccountRetryAfter, p.AccountRetryAfter)
		}
		pre.StoreErrs = mergeStoreErrs(pre.StoreErrs, p.StoreErrs)
	}
	v, err := a.verifyPassword(ctx, userID, rec.Hash, plain)
	if err != nil {
		return rec, v, err
	}
	var verdict attempts.LoginResult
	storeErrs := pre.StoreErrs
	for _, k := range keys {
		pre.StoreErrs = nil
		verdict = rules.Settle(ctx, a.cfg.LoginCounters, pre, k, "", v.OK, now)
		storeErrs = mergeStoreErrs(storeErrs, verdict.StoreErrs)
	}
	a.emitLoginDegraded(ctx, userID, "", false, storeErrs)
	switch verdict.Verdict {
	case attempts.VerdictThrottled:
		a.emit(ctx, audit.Event{Kind: audit.LoginLocked, UserID: userID, Method: string(MethodPassword), Reason: reasonReverify})
		return rec, v, throttledError("连续失败次数过多, 暂时锁定", DimensionAccount, verdict.RetryAfter)
	case attempts.VerdictAllowed:
		return rec, v, nil
	default:
		a.emit(ctx, audit.Event{Kind: audit.LoginDenied, UserID: userID, Method: string(MethodPassword), Reason: reasonReverify})
		return rec, v, newError(CodeInvalidCredentials, "凭据无效")
	}
}

// reasonReverify 登录类事件的 Reason: 这次是已登录的人再交口令 (近期认证、改口令), 不是登录。
const reasonReverify = "reverify"

func mergeStoreErrs(dst, src map[attempts.Dimension]error) map[attempts.Dimension]error {
	for d, err := range src {
		if dst == nil {
			dst = map[attempts.Dimension]error{}
		}
		dst[d] = err
	}
	return dst
}

// resetAccountCounters 清零一个账号在账号维度上的计数 (找回完成、凭设定码设了口令: 证明了是本人)。
// 来源维度不清。失败只发事件。
func (a *Accounts) resetAccountCounters(ctx context.Context, userID account.UserID, ids []IdentifierInfo, submitted string) {
	if a.cfg.LoginCounters == nil {
		return
	}
	for _, k := range accountCounterKeys(a.policy, userID, ids, submitted) {
		if err := attempts.Unlock(ctx, a.cfg.LoginCounters, k); err != nil {
			a.emit(ctx, audit.Event{Kind: audit.LoginAccountStoreUnavailable, UserID: userID, Dimension: string(DimensionAccount), Detail: err.Error()})
		}
	}
}
