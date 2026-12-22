package localaccounttest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// RunCounterStore 计数存储的契约。
//
// 登录名的大小写是否算同一个桶由存储的排序规则决定 (与用户名列一致), 这里不断言;
// 应用按自己的库调 AssertKeysShareBucket 或 AssertKeysDistinct 其中一个。
func RunCounterStore(t *testing.T, factory func(t *testing.T) localaccount.CounterStore) {
	t.Helper()
	run(t, slices.Concat(counterCases, counterDecayCases), func(t *testing.T, _ *Clock) localaccount.CounterStore { return factory(t) })
}

const acct = localaccount.CounterLoginAccount

// noDecay 不衰减的计数 (发码限量、码的累计失败)。衰减的契约见 counters_decay.go。
var noDecay localaccount.CounterDecay

var counterCases = []storeCase[localaccount.CounterStore]{
	{"没有的键: 零值且无错", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		st, err := s.PeekCounter(ctx, acct, "nobody")
		if err != nil || st != (localaccount.CounterState{}) {
			return failf("得到 (%+v, %v), 期望零值", st, err)
		}
		return nil
	}},
	{"Bump 返回自增之后的状态并记录首次与最近一次", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		st, err := s.BumpCounter(ctx, acct, "k", Base.Add(700*time.Millisecond), noDecay)
		if err != nil || st.Count != 1 || !sameSecond(st.FirstFailAt, Base) || !sameSecond(st.DecayFrom, Base) {
			return failf("首次 Bump 得到 (%+v, %v)", st, err)
		}
		later := Base.Add(30 * time.Second)
		if _, err := s.BumpCounter(ctx, acct, "k", later, noDecay); err != nil {
			return err
		}
		st, err = s.BumpCounter(ctx, acct, "k", later, noDecay)
		if err != nil || st.Count != 3 || !sameSecond(st.FirstFailAt, Base) || !sameSecond(st.DecayFrom, later) {
			return failf("三次 Bump 后得到 (%+v, %v): 首次不变、最近一次跟着走", st, err)
		}
		return nil
	}},
	{"Peek 只读", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		if _, err := s.BumpCounter(ctx, acct, "k", Base, noDecay); err != nil {
			return err
		}
		for range 3 {
			if st, err := s.PeekCounter(ctx, acct, "k"); err != nil || st.Count != 1 {
				return failf("Peek 改变了计数: (%+v, %v)", st, err)
			}
		}
		return nil
	}},
	{"Reset 清零; 不存在的键返回 nil; 之后是一段新的历史", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		if err := s.ResetCounter(ctx, acct, "nobody"); err != nil {
			return failf("Reset 不存在的键报错: %v", err)
		}
		if _, err := s.BumpCounter(ctx, acct, "k", Base, noDecay); err != nil {
			return err
		}
		if err := s.ResetCounter(ctx, acct, "k"); err != nil {
			return err
		}
		st, err := s.BumpCounter(ctx, acct, "k", Base.Add(time.Hour), noDecay)
		if err != nil || st.Count != 1 || !sameSecond(st.FirstFailAt, Base.Add(time.Hour)) {
			return failf("Reset 后重新计数应从 1 开始、首次时刻重置: (%+v, %v)", st, err)
		}
		return nil
	}},
	{"键之间、维度之间互不影响", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		for _, k := range []struct {
			dim localaccount.CounterDimension
			key string
		}{{acct, "a"}, {acct, "a"}, {acct, "b"}, {localaccount.CounterLoginSource, "a"}} {
			if _, err := s.BumpCounter(ctx, k.dim, k.key, Base, noDecay); err != nil {
				return err
			}
		}
		a, _ := s.PeekCounter(ctx, acct, "a")
		b, _ := s.PeekCounter(ctx, acct, "b")
		src, _ := s.PeekCounter(ctx, localaccount.CounterLoginSource, "a")
		if a.Count != 2 || b.Count != 1 || src.Count != 1 {
			return failf("串了: 账号维度 a=%d b=%d, 来源维度 a=%d (同一个键在两维里是两个计数)", a.Count, b.Count, src.Count)
		}
		if err := s.ResetCounter(ctx, acct, "a"); err != nil {
			return err
		}
		if src, _ := s.PeekCounter(ctx, localaccount.CounterLoginSource, "a"); src.Count != 1 {
			return failf("清一维的键波及了另一维")
		}
		return nil
	}},
	{"每一维都能存取", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		for _, d := range localaccount.AllCounterDimensions() {
			if st, err := s.BumpCounter(ctx, d, "k", Base, noDecay); err != nil || st.Count != 1 {
				return failf("维度 %s: (%+v, %v)", d, st, err)
			}
		}
		return nil
	}},
	{"并发 Bump 不丢计数, 且每次返回自己那一次的值 (1..n 的排列)", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		const n = 64
		seen := make([]int, n+1)
		var mu = make(chan struct{}, 1)
		if err := parallel(n, func(int) error {
			st, err := s.BumpCounter(ctx, acct, "hot", Base, noDecay)
			if err != nil {
				return err
			}
			mu <- struct{}{}
			if st.Count >= 1 && st.Count <= n {
				seen[st.Count]++
			}
			<-mu
			return nil
		}); err != nil {
			return err
		}
		st, _ := s.PeekCounter(ctx, acct, "hot")
		if st.Count != n {
			return failf("并发 %d 次 Bump 之后 Count=%d: 读-改-写竞态, 退避可被并发绕开", n, st.Count)
		}
		for c := 1; c <= n; c++ {
			if seen[c] != 1 {
				return failf("返回值不是 1..%d 的排列 (值 %d 出现了 %d 次): 自增与回读不在同一个原子区间", n, c, seen[c])
			}
		}
		return nil
	}},
	{"Purge 删掉最近一次早于界限的, 幂等", func(ctx context.Context, s localaccount.CounterStore, _ *Clock) error {
		if _, err := s.BumpCounter(ctx, acct, "old", Base, noDecay); err != nil {
			return err
		}
		if _, err := s.BumpCounter(ctx, acct, "new", Base.Add(2*time.Hour), noDecay); err != nil {
			return err
		}
		n, err := s.PurgeCounters(ctx, Base.Add(time.Hour))
		if err != nil || n != 1 {
			return failf("Purge 应删 1 条, 得到 (%d, %v)", n, err)
		}
		if n, err := s.PurgeCounters(ctx, Base.Add(time.Hour)); err != nil || n != 0 {
			return failf("再 Purge 一次应删 0 条, 得到 (%d, %v)", n, err)
		}
		old, _ := s.PeekCounter(ctx, acct, "old")
		newer, _ := s.PeekCounter(ctx, acct, "new")
		if old.Count != 0 || newer.Count != 1 {
			return failf("Purge 删错了: old=%d new=%d", old.Count, newer.Count)
		}
		return nil
	}},
}

// AssertKeysShareBucket 两个键落在同一个计数桶 (存储按不分大小写的排序规则比较登录名时用)。
func AssertKeysShareBucket(t *testing.T, s localaccount.CounterStore, a, b string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.BumpCounter(ctx, acct, a, Base, noDecay); err != nil {
		t.Fatal(err)
	}
	if st, err := s.PeekCounter(ctx, acct, b); err != nil || st.Count != 1 {
		t.Fatalf("%q 与 %q 应共用一个计数桶, 但 Peek(%q) = (%+v, %v): 换个大小写就绕开退避", a, b, b, st, err)
	}
}

// AssertKeysDistinct 两个键落在不同的计数桶 (存储逐字节比较登录名时用)。
func AssertKeysDistinct(t *testing.T, s localaccount.CounterStore, a, b string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.BumpCounter(ctx, acct, a, Base, noDecay); err != nil {
		t.Fatal(err)
	}
	if st, err := s.PeekCounter(ctx, acct, b); err != nil || st.Count != 0 {
		t.Fatalf("%q 与 %q 应是两个计数桶, 但 Peek(%q) = (%+v, %v): 打 A 会锁住 B", a, b, b, st, err)
	}
}
