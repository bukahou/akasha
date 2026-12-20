package attempts

import (
	"context"
	"time"
)

// LoginRules 登录失败计数的规则。
type LoginRules struct {
	Backoff Backoff
	// SourceOff 关掉来源维度。来源认不准、所有人的来源都相同时 (所有请求经同一个转发), 来源维度会把全站一起锁住,
	// 这时应用关掉它; 账号维度照常。
	SourceOff bool
	// LockoutBlocksCorrectPassword 账号维度处于退避中时, 口令对了也拒绝。false = 口令对的人不受账号维度约束
	// (账号维度只记录与告警, 不挡猜中的那一次); true = 退避期间一律拒绝 (挡在线猜测, 代价是任何人都能把
	// 别人的账号暂时锁住)。
	LockoutBlocksCorrectPassword bool
}

// LoginPre 校验口令之前的检查结果。来源维度命中时, 口令对不对都拒绝 (来源不是凭据内容, 同一来源下只在凭据上
// 不同的两组输入走完全相同的路径); 但门面仍要先做完等量的哈希工作再回答, 回答得快本身就是信号。
type LoginPre struct {
	SourceBlocked bool
	// SourceRetryAfter 来源维度还要等多久
	SourceRetryAfter time.Duration
	// AccountBlocked 账号维度此刻处于退避中 (只读, 没有计数)
	AccountBlocked    bool
	AccountRetryAfter time.Duration
	// SourceSkipped 来源是空串, 来源维度这次没有生效 (门面留痕; 关掉来源维度时不算)
	SourceSkipped bool
	// StoreErrs 计数存储出错的维度: 那一维这次没有生效 (fail-open, 门面留痕)
	StoreErrs map[Dimension]error
}

// Verdict 一次登录尝试的结论。
type Verdict int

const (
	// VerdictDenied 凭据不对 (对外同一个「凭据无效」)。零值: 漏了分支时最保守。
	VerdictDenied Verdict = iota
	// VerdictAllowed 放行。
	VerdictAllowed
	// VerdictThrottled 被限: Dimension 是哪一维, RetryAfter 还要等多久。
	VerdictThrottled
)

// LoginResult Settle 的结论。
type LoginResult struct {
	Verdict    Verdict
	Dimension  Dimension
	RetryAfter time.Duration
	// StoreErrs 计数存储出错的维度 (含 LoginPre 里的)
	StoreErrs map[Dimension]error
	// SourceSkipped 同 LoginPre
	SourceSkipped bool
}

// sourceInUse 来源维度这次是否生效。
func (r LoginRules) sourceInUse(source string) bool { return !r.SourceOff && source != "" }

// Pre 校验口令之前: 读两维的计数 (都不计数)。键都是提交上来的原文: 对不存在的登录名同样计数, 否则「有没有被计」
// 就泄露了账号是否存在; 也不在这里做规范化去对齐用户表 —— 计数键与用户名要共用同一条比较规则 (由存储的排序规则决定)。
func (r LoginRules) Pre(ctx context.Context, store Store, account, source string, now time.Time) LoginPre {
	var p LoginPre
	if r.sourceInUse(source) {
		if st, err := store.PeekCounter(ctx, DimSource, source); err != nil {
			p.storeErr(DimSource, err)
		} else if r.Backoff.Blocked(st, now) {
			p.SourceBlocked, p.SourceRetryAfter = true, r.Backoff.RetryAfter(st, now)
		}
	} else if !r.SourceOff {
		p.SourceSkipped = true
	}
	if st, err := store.PeekCounter(ctx, DimAccount, account); err != nil {
		p.storeErr(DimAccount, err)
	} else if r.Backoff.Blocked(st, now) {
		p.AccountBlocked, p.AccountRetryAfter = true, r.Backoff.RetryAfter(st, now)
	}
	return p
}

func (p *LoginPre) storeErr(dim Dimension, err error) {
	if p.StoreErrs == nil {
		p.StoreErrs = map[Dimension]error{}
	}
	p.StoreErrs[dim] = err
}

// Settle 口令校验之后结算: ok 是唯一一次口令校验的结果。
//
//   - 来源维度命中 → 被限 (不计数: 被拒的请求再计数会让窗口越拉越长)。
//   - 口令对 → 放行并清零两维; 除非账号维度处于退避中且 LockoutBlocksCorrectPassword → 被限。
//   - 口令不对、账号维度处于退避中 → 被限; 账号维度不再计数 (否则攻击方持续施压能把账号永久锁死),
//     来源维度照计 (撞已锁的账号也是在撞)。
//   - 口令不对 → 两维各计一次, 回凭据无效。
//
// 来源是空串时不拿它当键计数: 那会把所有来源不明的失败堆进同一行, 在阈值处把所有人一起拒掉。
func (r LoginRules) Settle(ctx context.Context, store Store, pre LoginPre, account, source string, ok bool, now time.Time) LoginResult {
	res := LoginResult{StoreErrs: pre.StoreErrs, SourceSkipped: pre.SourceSkipped}
	useSource := r.sourceInUse(source)
	switch {
	case pre.SourceBlocked:
		res.Verdict, res.Dimension, res.RetryAfter = VerdictThrottled, DimSource, pre.SourceRetryAfter
	case ok && pre.AccountBlocked && r.LockoutBlocksCorrectPassword:
		res.Verdict, res.Dimension, res.RetryAfter = VerdictThrottled, DimAccount, pre.AccountRetryAfter
	case ok:
		res.Verdict = VerdictAllowed
		if useSource {
			res.record(DimSource, store.ResetCounter(ctx, DimSource, source))
		}
		res.record(DimAccount, store.ResetCounter(ctx, DimAccount, account))
	case pre.AccountBlocked:
		res.Verdict, res.Dimension, res.RetryAfter = VerdictThrottled, DimAccount, pre.AccountRetryAfter
		if useSource {
			_, err := store.BumpCounter(ctx, DimSource, source, now)
			res.record(DimSource, err)
		}
	default:
		res.Verdict = VerdictDenied
		if useSource {
			_, err := store.BumpCounter(ctx, DimSource, source, now)
			res.record(DimSource, err)
		}
		_, err := store.BumpCounter(ctx, DimAccount, account, now)
		res.record(DimAccount, err)
	}
	return res
}

func (r *LoginResult) record(dim Dimension, err error) {
	if err == nil {
		return
	}
	if r.StoreErrs == nil {
		r.StoreErrs = map[Dimension]error{}
	}
	r.StoreErrs[dim] = err
}

// SourceCountAtLeastHalf 来源维度的计数是否已过阈值的一半 (登录的人机验证默认从这里开始要求,
// 不打扰正常用户)。来源不生效或存储出错时为 false。
func (r LoginRules) SourceCountAtLeastHalf(ctx context.Context, store Store, source string) (bool, error) {
	if !r.sourceInUse(source) {
		return false, nil
	}
	st, err := store.PeekCounter(ctx, DimSource, source)
	if err != nil {
		return false, err
	}
	return st.Count*2 >= r.Backoff.Threshold, nil
}

// Unlock 清掉一个登录名在账号维度的计数 (管理员解锁)。
func Unlock(ctx context.Context, store Store, account string) error {
	return store.ResetCounter(ctx, DimAccount, account)
}
