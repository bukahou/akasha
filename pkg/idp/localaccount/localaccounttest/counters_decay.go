package localaccounttest

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 带衰减的计数 (登录的两维)。期望值在这里另写一份, 不用库里的 CounterDecay.Bump 算: 内存实现用的就是它。

const (
	decayEvery   = 5 * time.Minute
	decayCeiling = 6
)

var decaying = localaccount.CounterDecay{Interval: decayEvery, Ceiling: decayCeiling}

// decayStep 在 Base + at 计一次, 之后应是 count 次、起点在 Base + from。
type decayStep struct {
	at    time.Duration
	count int
	from  time.Duration
}

// walkDecay 逐步计次并比对交回的与存着的。键的首次计数都在 Base。
func walkDecay(ctx context.Context, s localaccount.CounterStore, steps ...decayStep) error {
	for i, w := range steps {
		st, err := s.BumpCounter(ctx, acct, "k", Base.Add(w.at), decaying)
		if err != nil {
			return failf("第 %d 步: %v", i+1, err)
		}
		if st.Count != w.count || !sameSecond(st.DecayFrom, Base.Add(w.from)) || !sameSecond(st.FirstFailAt, Base) {
			return failf("第 %d 步 (+%v): 次数 %d、起点 +%v、首次 %v; 期望 %d、+%v、不变", i+1, w.at, st.Count, st.DecayFrom.Sub(Base), st.FirstFailAt, w.count, w.from)
		}
		if got, err := s.PeekCounter(ctx, acct, "k"); err != nil || got.Count != st.Count || !got.DecayFrom.Equal(st.DecayFrom) || !got.FirstFailAt.Equal(st.FirstFailAt) {
			return failf("第 %d 步: 存着的 %+v (%v) 与交回的 %+v 不同", i+1, got, err, st)
		}
	}
	return nil
}

var counterDecayCases = []storeCase[localaccount.CounterStore]{
	{"衰减: 过了几个间隔减几次, 不满一个间隔的零头留到下一次", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		m := time.Minute
		return walkDecay(ctx, s,
			decayStep{0, 1, 0}, decayStep{0, 2, 0}, decayStep{0, 3, 0},
			decayStep{4 * m, 4, 0},                      // 没满一个间隔: 起点不动
			decayStep{8 * m, 4, 5 * m},                  // 从起点算过了 8 分钟: 减 1 加 1, 零头 3 分钟留着
			decayStep{12 * m, 4, 10 * m},                // 起点设成「上一次计数」的话这里减不掉
			decayStep{26*m + 59*time.Second, 2, 25 * m}, // 一次跨 3 个间隔
		)
	}},
	{"衰减: 减到 0 之后从 1 计起, 起点只前移整数个间隔 (不设成此刻)", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		m := time.Minute
		return walkDecay(ctx, s, decayStep{0, 1, 0}, decayStep{0, 2, 0}, decayStep{61 * m, 1, 60 * m}, decayStep{64 * m, 2, 60 * m}, decayStep{65 * m, 2, 65 * m})
	}},
	{"衰减: 到封顶为止, 过了一个间隔就开始减", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		for range decayCeiling + 40 {
			if _, err := s.BumpCounter(ctx, acct, "k", Base, decaying); err != nil {
				return failf("到了封顶之后继续计数: %v (那一行没有变化, 不是错误)", err)
			}
		}
		m := time.Minute
		if st, err := s.PeekCounter(ctx, acct, "k"); err != nil || st.Count != decayCeiling {
			return failf("突发之后存着 %d 次 (%v), 期望封顶 %d: 不封顶的话几千次的突发要减几千个间隔", st.Count, err, decayCeiling)
		}
		return walkDecay(ctx, s, decayStep{(decayCeiling - 1) * 5 * m, 2, (decayCeiling - 1) * 5 * m})
	}},
	{"衰减: 时钟回拨时不减, 起点不后退", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		m := time.Minute
		if _, err := s.BumpCounter(ctx, acct, "k", Base, decaying); err != nil {
			return err
		}
		return walkDecay(ctx, s, decayStep{-7 * m, 2, 0}, decayStep{-24 * time.Hour, 3, 0}, decayStep{5 * m, 3, 5 * m})
	}},
	{"衰减: 先前不封顶地计到很多次的键, 先按封顶算再减", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		for range 40 {
			if _, err := s.BumpCounter(ctx, acct, "k", Base, noDecay); err != nil {
				return err
			}
		}
		return walkDecay(ctx, s, decayStep{10 * time.Minute, decayCeiling - 1, 10 * time.Minute})
	}},
	{"衰减: 很大的次数与时刻原样存取", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		far := time.Unix(253402300799, 0) // 9999 年
		d := localaccount.CounterDecay{Interval: 24 * time.Hour, Ceiling: 1 << 30}
		for i := range 2 {
			st, err := s.BumpCounter(ctx, acct, "k", far, d)
			if err != nil || st.Count != i+1 {
				return failf("第 %d 次: (%+v, %v)", i+1, st, err)
			}
		}
		if st, err := s.PeekCounter(ctx, acct, "k"); err != nil || st.Count != 2 || !sameSecond(st.DecayFrom, far) || !sameSecond(st.FirstFailAt, far) {
			return failf("读回 (%+v, %v), 期望 2 次、%v", st, err, far)
		}
		return nil
	}},
	{"衰减: 不合法的衰减报错, 不当成不衰减", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		for _, d := range []localaccount.CounterDecay{
			{Interval: 500 * time.Millisecond, Ceiling: 5}, {Interval: -time.Minute, Ceiling: 5}, {Interval: time.Minute}, {Ceiling: 5},
			{Interval: 90*time.Second + time.Millisecond, Ceiling: 5},
		} {
			if st, err := s.BumpCounter(ctx, acct, "k", Base, d); err == nil {
				return failf("衰减 %+v 应报错 (间隔不足 1 秒会除以 0), 得到 %+v", d, st)
			}
		}
		return nil
	}},
	{"衰减: 随机的一串计数与规则逐步相同", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		rnd := rand.New(rand.NewPCG(1, 2))
		var n, from, now int64 // 相对 Base 的秒
		every := int64(decayEvery / time.Second)
		for i := range 200 {
			now += rnd.Int64N(3*every) - every/2 // 有时回拨
			if n == 0 {
				n, from = 1, now
			} else {
				k := max(0, (now-from)/every)
				n, from = min(decayCeiling, max(0, n-k)+1), from+k*every
			}
			st, err := s.BumpCounter(ctx, acct, "walk", Base.Add(time.Duration(now)*time.Second), decaying)
			if err != nil || int64(st.Count) != n || st.DecayFrom.Unix() != Base.Unix()+from {
				return failf("第 %d 步 (+%d 秒): (%+v, %v), 期望 %d 次、起点 +%d 秒", i+1, now, st, err, n, from)
			}
		}
		return nil
	}},
	{"衰减: 并发时每次返回自己那一次的值, 到封顶为止", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		const goroutines, ceiling = 48, 30
		d := localaccount.CounterDecay{Interval: decayEvery, Ceiling: ceiling}
		for range 5 { // 5 次, 过两个间隔之后还剩 3 次
			if _, err := s.BumpCounter(ctx, acct, "hot", Base, d); err != nil {
				return err
			}
		}
		got := make(chan int, goroutines)
		if err := parallel(goroutines, func(int) error {
			st, err := s.BumpCounter(ctx, acct, "hot", Base.Add(11*time.Minute), d)
			got <- st.Count
			return err
		}); err != nil {
			return err
		}
		close(got)
		seen := map[int]int{}
		for n := range got {
			seen[n]++
		}
		for n := 4; n < ceiling; n++ {
			if seen[n] != 1 {
				return failf("值 %d 出现了 %d 次, 期望 4 到 %d 各一次 (衰减、自增与回读不在同一个原子操作里, 或衰减被减了几回)", n, seen[n], ceiling-1)
			}
		}
		if seen[ceiling] != goroutines-(ceiling-4) {
			return failf("封顶 %d 出现了 %d 次, 期望 %d", ceiling, seen[ceiling], goroutines-(ceiling-4))
		}
		return nil
	}},
}
