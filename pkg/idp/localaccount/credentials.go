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

// overlongStandIn 超长的口令换成它去做等量的工作。
const overlongStandIn = "too long"

// verifyPassword 口令校验唯一的调用点: 每个请求最多到这里一次, 用户不存在、没有口令、存的值认不出时传空串或原值,
// 由 Hasher 做满等量的工作并判不对。超长的口令 (上限与设口令时相同) 不拿去算: 换一个短的做满等量的工作, 一律判不对。错误只有两种, 都与凭据无关: 哈希排队超时 (被限) 与 ctx 结束。
func (a *Accounts) verifyPassword(ctx context.Context, userID account.UserID, stored, plain string) (passwordhash.Verdict, error) {
	tooLong := passwordhash.ExceedsRawLimit(plain, a.policy.Password.MaxLength)
	if tooLong {
		plain = overlongStandIn
	}
	v, err := a.hasher.Verify(ctx, stored, plain)
	if err != nil {
		return v, a.hashError(ctx, userID, err)
	}
	if tooLong {
		v.OK, v.Rehash = false, false
	}
	switch {
	case v.Rejected:
		a.emit(ctx, audit.Event{Kind: audit.PasswordStoredParamsRejected, UserID: userID})
	case v.AboveTarget:
		a.emit(ctx, audit.Event{Kind: audit.PasswordLegacyCostAboveTarget, UserID: userID, Detail: passwordhash.Algorithm(stored)})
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

// reverifyPassword 已登录的人再交一次口令 (近期认证、改口令)。带着有效的设备凭据时与登录一样, 只看、只计这台设备自己的键: 别人在
// 别处输错锁不住已经登录的本人。否则与登录共用账号维度的计数 (accountCounterKeys:
// 这个账号能用来登录的每个标识), 被锁时口令对也拒绝 (策略), 先做完等量的哈希; 不看来源维度 (它挡的是
// 「一个来源撞很多账号」, 这里的人已经认证过)。错误: invalid_credentials、throttled、lookup_unavailable。
func (a *Accounts) reverifyPassword(ctx context.Context, userID account.UserID, plain string, held DeviceCredentials) (PasswordRecord, passwordhash.Verdict, error) {
	ids, err := a.listIdentifiers(ctx, userID)
	if err != nil {
		return PasswordRecord{}, passwordhash.Verdict{}, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return PasswordRecord{}, passwordhash.Verdict{}, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	keys, detail := accountCounterKeys(a.policy, userID, ids), ""
	if known, ok := a.knownDevice(held, userID, rec.ChangedAt); ok {
		keys, detail = []string{deviceKey(known)}, detailOnKnownDevice
	}
	rules := a.login
	rules.SourceOff = true
	now := a.now()
	// 任何一个键处于退避中, 这一次就被限 (各键都不再计数); 结算按各键自己读到的计数判
	pres := make([]attempts.LoginPre, len(keys))
	var blocked bool
	var wait time.Duration
	var storeErrs map[attempts.Dimension]error
	for i, k := range keys {
		pres[i] = rules.Pre(ctx, a.cfg.LoginCounters, k, "", now)
		if pres[i].AccountBlocked {
			blocked, wait = true, max(wait, pres[i].AccountRetryAfter)
		}
		storeErrs = mergeStoreErrs(storeErrs, pres[i].StoreErrs)
	}
	v, err := a.verifyPassword(ctx, userID, rec.Hash, plain)
	if err != nil {
		return rec, v, err
	}
	verdict := attempts.VerdictAllowed
	if !v.OK {
		verdict = attempts.VerdictDenied
	}
	for i, k := range keys {
		pre := pres[i]
		pre.StoreErrs = nil
		pre.AccountBlocked, pre.AccountRetryAfter = blocked, wait
		res := rules.Settle(ctx, a.cfg.LoginCounters, pre, k, "", v.OK, now)
		storeErrs = mergeStoreErrs(storeErrs, res.StoreErrs)
		if res.Verdict == attempts.VerdictThrottled {
			verdict, wait = attempts.VerdictThrottled, max(wait, res.RetryAfter)
		}
	}
	a.emitLoginDegraded(ctx, userID, "", false, storeErrs)
	switch verdict {
	case attempts.VerdictThrottled:
		a.emit(ctx, audit.Event{Kind: audit.LoginLocked, UserID: userID, Method: string(MethodPassword), Reason: reasonReverify, Detail: detail})
		return rec, v, throttledError("连续失败次数过多, 暂时锁定", DimensionAccount, wait)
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
// 来源维度不清; 登录过的设备自己的也不清 (走完之后换新凭据, 就是新的键)。失败只发事件。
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
