// Package attempts 失败计数与退避的规则。
//
// 存储只记事实 (State), 判定全在 Backoff 里: 退避曲线若落进各个存储实现, 同一份策略就写了 N 遍,
// 调一次阈值要做 N 次数据迁移。
//
// 退避是拒绝, 不是变慢: 任何「响应时间随账号状态变化」的机制本身就是预言机。
package attempts

import (
	"errors"
	"time"
)

// State 一个计数键的原始事实。不含「锁到何时」之类的判定结果。
type State struct {
	Count       int
	FirstFailAt time.Time
	LastFailAt  time.Time
}

// Backoff 达到阈值即拒绝; 计数随时间线性衰减; 判定时有封顶。
type Backoff struct {
	// Threshold 有效计数达到它即处于退避中。
	Threshold int
	// Ceiling 有效计数的封顶。没有封顶时, 一次几千次的分布式突发会造出按比例超长的锁定
	// (线性衰减要衰减几千个周期)。封顶只发生在判定里, 存储仍记真实计数。0 = 不封顶。
	Ceiling int
	// DecayInterval 每过这么久, 有效计数减一。没有衰减时会跨周期单调累积 (打到阈值 → 等 → 补一次
	// → 计数更高 → 窗口更长), 等于软化版的永久锁死, 所以衰减不是可选项。
	DecayInterval time.Duration
}

// DefaultBackoff 阈值 10、封顶 20、每 5 分钟衰减 1。
// 最坏锁定时长 = (Ceiling − Threshold + 1) × DecayInterval = 55 分钟 (判定是 有效计数 >= 阈值,
// 要衰减到 9 才放行), 且维持它需要攻击方持续施压 (每次计数都把最近一次失败推到当下)。
func DefaultBackoff() Backoff {
	return Backoff{Threshold: 10, Ceiling: 20, DecayInterval: 5 * time.Minute}
}

// Blocked 这个状态此刻是否处于退避中。纯函数, 不做 I/O。
func (b Backoff) Blocked(s State, now time.Time) bool {
	return b.effective(s, now) >= b.Threshold
}

// Spent 这个状态已衰减完 (有效计数到了 0): 删掉它与留着它的判定结果相同。纯函数。
func (b Backoff) Spent(s State, now time.Time) bool { return b.effective(s, now) <= 0 }

func (b Backoff) effective(s State, now time.Time) int {
	if s.Count <= 0 {
		return 0
	}
	c := s.Count
	if b.Ceiling > 0 && c > b.Ceiling {
		c = b.Ceiling
	}
	if b.DecayInterval > 0 && now.After(s.LastFailAt) {
		c -= int(now.Sub(s.LastFailAt) / b.DecayInterval)
	}
	return c
}

// reachedBefore 一次已经计进 post 的尝试, 在它之前这一维是否已到阈值。pre 是这一次计数之前读到的状态:
// 之前的有效计数 (按 pre 衰减过), 加上读与自增之间别的请求计上的次数 (都发生在此刻, 不衰减)。
// 读与自增之间被清零过 (post 比 pre 还少) 时按清零之后的历史算。
func (b Backoff) reachedBefore(pre, post State, now time.Time) bool {
	others := post.Count - 1 - pre.Count
	if others < 0 {
		return post.Count-1 >= b.Threshold
	}
	return max(0, b.effective(pre, now))+others >= b.Threshold
}

var (
	errThresholdNotPositive  = errors.New("退避阈值必须为正")
	errCeilingBelowThreshold = errors.New("退避封顶不得小于阈值, 否则永不触发")
	errDecayNotPositive      = errors.New("退避的衰减间隔必须为正 (关闭衰减会跨周期单调累积)")
)

// Validate 构造期自检。
func (b Backoff) Validate() error {
	switch {
	case b.Threshold <= 0:
		return errThresholdNotPositive
	case b.Ceiling > 0 && b.Ceiling < b.Threshold:
		return errCeilingBelowThreshold
	case b.DecayInterval <= 0:
		return errDecayNotPositive
	}
	return nil
}

// RetryAfter 从 now 起还要等多久才不再处于退避中 (没被拦时为 0)。按「之后不再有新的失败」估计,
// 即最坏情况下的下界: 期间每多一次计数都会把它推后。
func (b Backoff) RetryAfter(s State, now time.Time) time.Duration {
	if !b.Blocked(s, now) {
		return 0
	}
	c := s.Count
	if b.Ceiling > 0 && c > b.Ceiling {
		c = b.Ceiling
	}
	// 有效计数 = c − ⌊(t − last) / decay⌋ < 阈值 ⇔ t − last ≥ (c − 阈值 + 1) × decay
	free := s.LastFailAt.Add(time.Duration(c-b.Threshold+1) * b.DecayInterval)
	if d := free.Sub(now); d > 0 {
		return d
	}
	return 0
}

// RoundUpToMinute 给人看的等待时长: 不足一分钟按一分钟, 其余向上取整到分钟。
func RoundUpToMinute(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return ((d + time.Minute - 1) / time.Minute) * time.Minute
}
