package attempts

import (
	"context"
	"time"
)

// LoginRules 登录失败计数的规则。
//
// 判定一律在一次原子的存储操作之后做 (先计数、后判定): 口令不对时先自增、按这次自增之后的值判;
// 口令对时判定前再读一次。同一时刻到达的一批请求因此被存储排出先后 (1, 2, 3 …), 排在阈值之后的那些
// 即使与前面的同时到达也被限 —— 「校验之前读一次、校验之后按那次读到的值结算」会让一整批并发的猜测
// 都按「还没到阈值」评估。
type LoginRules struct {
	// Account 账号维度 (按提交的登录名) 的退避。
	Account Backoff
	// Source 来源维度 (按来源) 的退避。门槛比账号维度高: 它挡的是「一个来源撞很多账号」, 同一来源下
	// 本来就有很多真实用户 (共享出口)。
	Source Backoff
	// SourceOff 关掉来源维度。来源认不准、所有人的来源都相同时 (所有请求经同一个转发), 来源维度会把全站一起锁住,
	// 这时应用关掉它; 账号维度照常。
	SourceOff bool
	// AccountOff 不看账号维度 (只按来源限次的路径用, 如凭码设口令: 码自己有按行与累计的上限)。
	AccountOff bool
	// LockoutBlocksCorrectPassword 账号维度处于退避中时, 口令对了也拒绝。false = 口令对的人不受账号维度约束
	// (账号维度只记录与告警, 不挡猜中的那一次); true = 退避期间一律拒绝 (挡在线猜测, 代价是任何人都能把
	// 别人的账号暂时锁住)。
	LockoutBlocksCorrectPassword bool
}

// Validate 构造期自检。
func (r LoginRules) Validate() error {
	if err := r.Account.Validate(); err != nil {
		return err
	}
	return r.Source.Validate()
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

	// source、account 读到的原始计数 (结算时据此算出「这一次之前」有多少次)
	source, account State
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

// Pre 校验口令之前: 读两维的计数 (都不计数)。已经处于退避中的维度, 这一次不再给它计数 (被拒的请求再计数会让
// 窗口越拉越长)。键都是提交上来的原文: 对不存在的登录名同样计数, 否则「有没有被计」就泄露了账号是否存在;
// 也不在这里做规范化去对齐用户表 —— 计数键与用户名要共用同一条比较规则 (由存储的排序规则决定)。
func (r LoginRules) Pre(ctx context.Context, store Store, account, source string, now time.Time) LoginPre {
	var p LoginPre
	if r.sourceInUse(source) {
		if st, err := store.PeekCounter(ctx, DimSource, source); err != nil {
			p.storeErr(DimSource, err)
		} else {
			p.source = st
			if r.Source.Blocked(st, now) {
				p.SourceBlocked, p.SourceRetryAfter = true, r.Source.RetryAfter(st, now)
			}
		}
	} else if !r.SourceOff {
		p.SourceSkipped = true
	}
	if r.AccountOff {
		return p
	}
	if st, err := store.PeekCounter(ctx, DimAccount, account); err != nil {
		p.storeErr(DimAccount, err)
	} else {
		p.account = st
		if r.Account.Blocked(st, now) {
			p.AccountBlocked, p.AccountRetryAfter = true, r.Account.RetryAfter(st, now)
		}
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
//   - 来源维度在校验之前已处于退避中 → 被限 (不计数)。
//   - 口令不对 → 先给来源维度计一次, 按自增之后的值判 (这一次之前已到门槛 → 被限, 账号维度不再计); 账号维度在
//     校验之前已处于退避中 → 被限, 账号维度不再计数 (否则攻击方持续施压能把账号永久锁死); 否则给账号维度计一次,
//     同样按自增之后的值判, 没到门槛才是凭据无效。
//   - 口令对 → 判定前再读一次两维 (这一刻之前计上的失败都算数): 来源维度到了门槛 → 被限; 账号维度到了门槛且
//     LockoutBlocksCorrectPassword → 被限; 否则放行并清零账号维度。来源维度不清零 (清零的话, 攻击方插一次自己账号的
//     成功登录就能让同一来源的计数永远到不了门槛), 让它按衰减自然下降。
//
// 来源是空串时不拿它当键计数: 那会把所有来源不明的失败堆进同一行, 在门槛处把所有人一起拒掉。
func (r LoginRules) Settle(ctx context.Context, store Store, pre LoginPre, account, source string, ok bool, now time.Time) LoginResult {
	res := LoginResult{StoreErrs: pre.StoreErrs, SourceSkipped: pre.SourceSkipped}
	switch {
	case pre.SourceBlocked:
		return res.throttled(DimSource, pre.SourceRetryAfter)
	case ok:
		return r.settleCorrect(ctx, store, pre, account, source, now, res)
	default:
		return r.settleWrong(ctx, store, pre, account, source, now, res)
	}
}

func (r LoginRules) settleWrong(ctx context.Context, store Store, pre LoginPre, account, source string, now time.Time, res LoginResult) LoginResult {
	if r.sourceInUse(source) {
		st, err := store.BumpCounter(ctx, DimSource, source, now)
		res.record(DimSource, err)
		if err == nil && r.Source.reachedBefore(pre.source, st, now) {
			return res.throttled(DimSource, r.Source.RetryAfter(st, now))
		}
	}
	if r.AccountOff {
		res.Verdict = VerdictDenied
		return res
	}
	if pre.AccountBlocked {
		return res.throttled(DimAccount, pre.AccountRetryAfter)
	}
	st, err := store.BumpCounter(ctx, DimAccount, account, now)
	res.record(DimAccount, err)
	if err == nil && r.Account.reachedBefore(pre.account, st, now) {
		return res.throttled(DimAccount, r.Account.RetryAfter(st, now))
	}
	res.Verdict = VerdictDenied
	return res
}

func (r LoginRules) settleCorrect(ctx context.Context, store Store, pre LoginPre, account, source string, now time.Time, res LoginResult) LoginResult {
	if r.sourceInUse(source) {
		st, err := store.PeekCounter(ctx, DimSource, source)
		res.record(DimSource, err)
		if err == nil && r.Source.Blocked(st, now) {
			return res.throttled(DimSource, r.Source.RetryAfter(st, now))
		}
	}
	if !r.AccountOff {
		if r.LockoutBlocksCorrectPassword {
			blocked, wait := pre.AccountBlocked, pre.AccountRetryAfter
			if !blocked {
				st, err := store.PeekCounter(ctx, DimAccount, account)
				res.record(DimAccount, err)
				if err == nil && r.Account.Blocked(st, now) {
					blocked, wait = true, r.Account.RetryAfter(st, now)
				}
			}
			if blocked {
				return res.throttled(DimAccount, wait)
			}
		}
		res.record(DimAccount, store.ResetCounter(ctx, DimAccount, account))
	}
	res.Verdict = VerdictAllowed
	return res
}

func (r LoginResult) throttled(dim Dimension, wait time.Duration) LoginResult {
	r.Verdict, r.Dimension, r.RetryAfter = VerdictThrottled, dim, wait
	return r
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

// SourceCountAtLeastHalf 来源维度的计数是否已过门槛的一半 (登录的人机验证默认从这里开始要求,
// 不打扰正常用户)。来源不生效或存储出错时为 false。
func (r LoginRules) SourceCountAtLeastHalf(ctx context.Context, store Store, source string) (bool, error) {
	if !r.sourceInUse(source) {
		return false, nil
	}
	st, err := store.PeekCounter(ctx, DimSource, source)
	if err != nil {
		return false, err
	}
	return st.Count*2 >= r.Source.Threshold, nil
}

// Unlock 清掉一个登录名在账号维度的计数 (管理员解锁)。
func Unlock(ctx context.Context, store Store, account string) error {
	return store.ResetCounter(ctx, DimAccount, account)
}
