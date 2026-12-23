package localaccount

import (
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
)

// ThrottleRules 登录失败计数的规则 (给页面说「连续错几次会被暂时锁定、最长锁多久」)。
type ThrottleRules struct {
	// Threshold 连续失败到这么多次即处于退避中 (账号维度)
	Threshold int
	// SourceThreshold 同一来源的失败合计到这么多次, 这个来源的登录一律被限 (来源维度开着时)
	SourceThreshold int
	// Ceiling 计数的封顶 (决定最长锁多久)
	Ceiling int
	// DecayInterval 每过这么久计数减一
	DecayInterval time.Duration
	// MaxLockout 最长锁多久 (持续失败、计数到了封顶之后)
	MaxLockout time.Duration
	// CorrectPasswordBypassesLockout 退避期间口令对照样放行 (默认 false: 一律拒绝)
	CorrectPasswordBypassesLockout bool
	// SourceDimension 来源维度开着 (一个来源撞很多账号时也会被限)
	SourceDimension bool
}

// ThrottleRules 生效的登录失败计数规则。
func (a *Accounts) ThrottleRules() ThrottleRules { return throttleRulesOf(a.policy.Login) }

// DefaultThrottleRules 默认策略 (Policy 的零值) 下的登录失败计数规则。
func DefaultThrottleRules() ThrottleRules {
	p, err := Policy{}.resolve()
	if err != nil {
		panic("localaccount: 默认策略不合法: " + err.Error()) // 零值策略的默认值写在本包里, 不合法是本包的错
	}
	return throttleRulesOf(p.Login)
}

// CounterHold 一个计数此刻起不起作用 (给有条目上限的存储挑淘汰对象; 只看事实, 不做 I/O)。
type CounterHold struct {
	// Spent 已衰减完 (还剩 0 次): 删掉它与留着它的判定结果相同
	Spent bool
	// SpentAt 预计到这个时刻衰减完 (按「之后不再有新的失败」估); 零值 = 不知道
	SpentAt time.Time
	// LockedUntil 处于退避中时, 预计到这个时刻解除 (按「之后不再有新的失败」估); 零值 = 没被锁
	LockedUntil time.Time
}

// Hold 按这套规则判一个登录计数 (CounterLoginAccount、CounterLoginSource) 此刻的作用。别的维 (发码、码的累计失败)
// 是固定窗口, 不在这套规则里: 返回零值 (不知道过没过期, 也不算锁着)。
func (r ThrottleRules) Hold(dim CounterDimension, st CounterState, now time.Time) CounterHold {
	rules := loginRulesOf(LoginPolicy{Threshold: r.Threshold, Ceiling: r.Ceiling, DecayInterval: r.DecayInterval, SourceThreshold: r.SourceThreshold})
	var b attempts.Backoff
	switch dim {
	case CounterLoginAccount:
		b = rules.Account
	case CounterLoginSource:
		b = rules.Source
	default:
		return CounterHold{}
	}
	if b.DecayInterval <= 0 {
		return CounterHold{} // 零值的规则判不了
	}
	h := CounterHold{Spent: b.Remaining(st, now) == 0, SpentAt: b.SpentAt(st)}
	if wait := b.RetryAfter(st, now); wait > 0 {
		h.LockedUntil = now.Add(wait)
	}
	return h
}

// throttleRulesOf 策略 → 给页面与存储看的规则。
func throttleRulesOf(l LoginPolicy) ThrottleRules {
	return ThrottleRules{
		Threshold: l.Threshold, SourceThreshold: l.SourceThreshold, Ceiling: l.Ceiling, DecayInterval: l.DecayInterval,
		MaxLockout:                     time.Duration(l.Ceiling-l.Threshold+1) * l.DecayInterval,
		CorrectPasswordBypassesLockout: l.CorrectPasswordBypassesLockout,
		SourceDimension:                l.SourceDimension != SourceDimensionOff,
	}
}
