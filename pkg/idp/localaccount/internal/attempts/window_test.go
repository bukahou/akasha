package attempts

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestWindowKey_持久格式(t *testing.T) {
	if got := WindowKey("send:global", time.Unix(1700000000, 0)); got != "send:global\x00w1700000000" {
		t.Fatalf("分段的键 %q", got)
	}
}

func TestWindowStart(t *testing.T) {
	w := 10 * time.Minute
	for name, c := range map[string]struct {
		now   time.Time
		start time.Time
		k     int64
	}{
		"第 0 段":        {base.Add(9 * time.Minute), base, 0},
		"第 1 段的起点":     {base.Add(10 * time.Minute), base.Add(10 * time.Minute), 1},
		"第 3 段":        {base.Add(35 * time.Minute), base.Add(30 * time.Minute), 3},
		"时钟比起点早 (副本差)": {base.Add(-time.Minute), base, 0},
	} {
		start, k := windowStart(base, w, c.now)
		if !start.Equal(c.start) || k != c.k {
			t.Errorf("%s: 起点 %v 第 %d 段, 期望 %v 第 %d 段", name, start, k, c.start, c.k)
		}
	}
	if _, k := windowStart(time.Time{}, w, base); k != 0 {
		t.Error("没有起点时应算第 0 段")
	}
}

// 窗口刚过时同时到达的一批: 每一个拿到的都是这一段里不同的次数 (1..n), 没有谁清掉别人的计数。
func TestBumpInWindow_窗口刚过时并发(t *testing.T) {
	const n = 20
	w := time.Hour
	store := newFakeStore()
	ctx := context.Background()
	for range 9 {
		if _, err := store.BumpCounter(ctx, DimCodeFailures, "code:p:u", base.Add(-w-time.Second), Decay{}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var got []int
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := BumpInWindow(ctx, store, DimCodeFailures, "code:p:u", w, base)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			got = append(got, c.Count)
			mu.Unlock()
		}()
	}
	wg.Wait()
	slices.Sort(got)
	for i, c := range got {
		if c != i+1 {
			t.Fatalf("这一段里各次拿到的次数 %v, 期望 1..%d 各一次", got, n)
		}
	}
	peek, err := PeekInWindow(ctx, store, DimCodeFailures, "code:p:u", w, base)
	if err != nil || peek.Count != n || !peek.Start.Equal(base.Add(-time.Second)) {
		t.Fatalf("读到这一段 %+v (%v), 期望 %d 次、起点是第一次计数之后一个窗口", peek, err, n)
	}
	if peek.Anchor.Count != 9+n {
		t.Fatalf("键本身应一直累加: %d", peek.Anchor.Count)
	}
}
