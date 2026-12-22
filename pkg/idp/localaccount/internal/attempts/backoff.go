// Package attempts 失败计数与退避的规则。
//
// 存储记事实 (State) 并在自增时顺带减掉该衰减的 (Decay): 只在读的时候减的话, 每一次新的失败都把起点推到此刻, 之前
// 过去的时间白过了, 次数只增不减。到没到阈值的判定全在 Backoff 里: 落进各个存储实现, 同一份策略就写了 N 遍。
//
// 退避是拒绝, 不是变慢: 任何「响应时间随账号状态变化」的机制本身就是预言机。
package attempts

import (
	"errors"
	"time"
)

// State 一个计数键的原始事实。不含「锁到何时」之类的判定结果。时刻是整秒。
type State struct {
	Count int
	// FirstFailAt 这个键 (从头或清零之后) 第一次计数的时刻。
	FirstFailAt time.Time
	// DecayFrom 衰减从哪一刻起算: 次数是「到这一刻为止已经减过」之后的值。不衰减的计数 (Decay 的零值) 里就是最近一次计数的
	// 时刻; 衰减的计数里早于最近一次计数不到一个间隔 (没满一个间隔的零头留着)。
	DecayFrom time.Time
}

// Decay 自增时要顺带做的衰减。零值 = 不衰减、不封顶。
type Decay struct {
	// Interval 每过完整的一段, 次数减一。整秒、至少 1 秒 (存储按整秒算)。
	Interval time.Duration
	// Ceiling 次数的封顶。没有封顶时, 一次几千次的突发要减几千段才会降下来。
	Ceiling int
}

var errBadDecay = errors.New("计数的衰减不合法: 间隔要是整秒、至少 1 秒, 封顶要为正 (或两样都不给 = 不衰减)")

// Validate 存储拿到不合法的衰减时报错, 不当成「不衰减」。
func (d Decay) Validate() error {
	if d == (Decay{}) {
		return nil
	}
	if d.Interval < time.Second || d.Interval%time.Second != 0 || d.Ceiling < 1 {
		return errBadDecay
	}
	return nil
}

// Bump 自增一次之后的状态 (规则只在这里写成 Go 一份, 内存实现直接用它; SQL 与 Redis 的语句要得到同样的结果, 由契约测试
// 逐条比)。now 截到整秒。
//
// 过了 k 个完整的间隔: 次数 = min(封顶, max(0, min(封顶, 次数) − k) + 1), 起点前移 k 个间隔 —— 不是设成现在: 零头要留着,
// 否则每 4 分钟错一次、5 分钟减一次的键永远减不下来。减到 0 时同样只前移 k 段 (这一次计上的早不到一个间隔消掉),
// 这样两列各自只看自己的旧值与 now, 一条 SQL 就写得出来。里面那层 min 只对超过封顶的旧行起作用 (先前不封顶地计数留下的、
// 或封顶调低过)。now 早于起点 (副本之间的时钟差) 时 k 为 0, 起点不后退。
func (d Decay) Bump(s State, now time.Time) State {
	now = now.Truncate(time.Second)
	switch {
	case s.Count <= 0:
		return State{Count: 1, FirstFailAt: now, DecayFrom: now}
	case d.Interval <= 0:
		s.Count++
		s.DecayFrom = now
		return s
	}
	k := elapsed(s.DecayFrom, now, d.Interval)
	s.Count = min(d.Ceiling, int(max(0, int64(min(d.Ceiling, s.Count))-k))+1)
	s.DecayFrom = s.DecayFrom.Add(time.Duration(k) * d.Interval)
	return s
}

// elapsed from 到 now 过了几个完整的间隔 (now 早于 from 时为 0)。
func elapsed(from, now time.Time, interval time.Duration) int64 {
	if interval <= 0 || !now.After(from) {
		return 0
	}
	return int64(now.Sub(from) / interval)
}

// Backoff 达到阈值即拒绝; 计数随时间线性衰减, 有封顶。
type Backoff struct {
	// Threshold 有效计数达到它即处于退避中。
	Threshold int
	// Ceiling 计数的封顶。没有封顶时, 一次几千次的分布式突发会造出按比例超长的锁定
	// (线性衰减要衰减几千个周期)。至少比阈值大 1: 到顶之后并发的每一次读到的都是封顶那个数, 封顶等于阈值时
	// 「这一次之前」永远差一次到阈值, 每一次都会放行。
	Ceiling int
	// DecayInterval 每过这么久, 计数减一。没有衰减时会跨周期单调累积 (打到阈值 → 等 → 补一次
	// → 计数更高 → 窗口更长), 等于软化版的永久锁死, 所以衰减不是可选项。
	DecayInterval time.Duration
}

// DefaultBackoff 阈值 10、封顶 20、每 5 分钟衰减 1。
// 最坏锁定时长 = (Ceiling − Threshold + 1) × DecayInterval = 55 分钟 (判定是 有效计数 >= 阈值,
// 要衰减到 9 才放行), 且维持它需要攻击方持续施压。
func DefaultBackoff() Backoff {
	return Backoff{Threshold: 10, Ceiling: 20, DecayInterval: 5 * time.Minute}
}

// Decay 给这一维计数时交给存储的衰减。
func (b Backoff) Decay() Decay { return Decay{Interval: b.DecayInterval, Ceiling: b.Ceiling} }

// Remaining 此刻还剩多少次: 存着的次数封顶、再减掉起点到 now 之间过完的间隔。判定、还要等多久、人机验证的「过半」、
// 内存实现挑淘汰对象都用它。纯函数, 不做 I/O。
func (b Backoff) Remaining(s State, now time.Time) int {
	return int(max(0, int64(b.capped(s))-elapsed(s.DecayFrom, now, b.DecayInterval)))
}

func (b Backoff) capped(s State) int {
	if b.Ceiling > 0 {
		return min(s.Count, b.Ceiling)
	}
	return s.Count
}

// Blocked 这个状态此刻是否处于退避中。
func (b Backoff) Blocked(s State, now time.Time) bool { return b.Remaining(s, now) >= b.Threshold }

// reachedBeforeThis 一次已经计进 post 的尝试 (post 是这一次自增之后的状态), 在它之前是否已到阈值。自增时已经减过该衰减的,
// 减掉这一次自己就是「之前还剩的」; 读与自增之间别的请求计上的也都在里面。
func (b Backoff) reachedBeforeThis(post State) bool { return b.capped(post)-1 >= b.Threshold }

// SpentAt 衰减完 (还剩 0 次) 的时刻, 按之后不再有新的失败算。过了它, 删掉这一行与留着它只差下一次计数早不到一个间隔消掉。
func (b Backoff) SpentAt(s State) time.Time {
	return s.DecayFrom.Add(time.Duration(b.capped(s)) * b.DecayInterval)
}

var (
	errThresholdNotPositive  = errors.New("退避阈值必须为正")
	errCeilingBelowThreshold = errors.New("退避封顶至少要比阈值大 1, 否则到顶之后并发的尝试每一次都放行")
	errDecayNotWholeSeconds  = errors.New("退避的衰减间隔必须是整秒、至少 1 秒 (关闭衰减会跨周期单调累积)")
)

// Validate 构造期自检。
func (b Backoff) Validate() error {
	switch {
	case b.Threshold <= 0:
		return errThresholdNotPositive
	case b.Ceiling <= b.Threshold:
		return errCeilingBelowThreshold
	case b.Decay().Validate() != nil:
		return errDecayNotWholeSeconds
	}
	return nil
}

// RetryAfter 从 now 起还要等多久才不再处于退避中 (没被拦时为 0)。按「之后不再有新的失败」估计,
// 即最坏情况下的下界: 期间每多一次计数都会把它推后。
func (b Backoff) RetryAfter(s State, now time.Time) time.Duration {
	if !b.Blocked(s, now) {
		return 0
	}
	// 还剩 = c − ⌊(t − from) / decay⌋ < 阈值 ⇔ t − from ≥ (c − 阈值 + 1) × decay
	free := s.DecayFrom.Add(time.Duration(b.capped(s)-b.Threshold+1) * b.DecayInterval)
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
