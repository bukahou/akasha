package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock 测试用的时钟: 只在 advance 时前进。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestMemory(t *testing.T, rule Rule, maxKeys int) (*Memory, *fakeClock) {
	t.Helper()
	m, err := NewMemory(rule, maxKeys)
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	clock := newFakeClock()
	m.now = clock.now
	return m, clock
}

func TestRuleValidate(t *testing.T) {
	bad := []Rule{
		{Rate: 0, Burst: 1},
		{Rate: -1, Burst: 1},
		{Rate: math.NaN(), Burst: 1},
		{Rate: math.Inf(1), Burst: 1},
		{Rate: 1, Burst: 0},
		{Rate: 1, Burst: -3},
	}
	for _, r := range bad {
		if r.Validate() == nil {
			t.Errorf("%+v 应当被拒", r)
		}
	}
	// 对照: 合法的规则, 包括每秒不到一个
	for _, r := range []Rule{{Rate: 1, Burst: 1}, {Rate: 0.1, Burst: 5}, {Rate: 50, Burst: 500}} {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v 应当通过, 却报 %v", r, err)
		}
	}
	if _, err := NewMemory(Rule{Rate: 1, Burst: 1}, 0); err == nil {
		t.Error("容量 0 应当被拒")
	}
}

// TestMemory_突发用完后拒绝并给出等待时长 桶里攒的用完就拒, 等够时间又能放行。
func TestMemory_突发用完后拒绝并给出等待时长(t *testing.T) {
	m, clock := newTestMemory(t, Rule{Rate: 2, Burst: 3}, 10)
	ctx := context.Background()
	for i := range 3 {
		if d := m.Take(ctx, "a"); !d.Allowed {
			t.Fatalf("第 %d 个应当放行", i+1)
		}
	}
	d := m.Take(ctx, "a")
	if d.Allowed {
		t.Fatal("突发用完后应当拒绝")
	}
	// 每秒 2 个: 下一个配额 0.5 秒后才有
	if d.RetryAfter <= 0 || d.RetryAfter > 500*time.Millisecond {
		t.Errorf("RetryAfter = %v, 应在 (0, 500ms]", d.RetryAfter)
	}
	// 被拒的那次不占配额: 等到 RetryAfter 恰好能放行一个
	clock.advance(d.RetryAfter)
	if !m.Take(ctx, "a").Allowed {
		t.Error("等够 RetryAfter 后应当放行")
	}
	if m.Take(ctx, "a").Allowed {
		t.Error("只补回了一个, 紧接着的第二个应当被拒")
	}
}

func TestMemory_不同的键各算各的(t *testing.T) {
	m, _ := newTestMemory(t, Rule{Rate: 1, Burst: 1}, 10)
	ctx := context.Background()
	if !m.Take(ctx, "a").Allowed || m.Take(ctx, "a").Allowed {
		t.Fatal("a: 第一个放行, 第二个拒绝")
	}
	if !m.Take(ctx, "b").Allowed {
		t.Error("a 用完了不该影响 b")
	}
}

// TestMemory_表有上限且丢掉最久没用的 随便编的 key 撑不大表; 丢的是最久没用的那个。
func TestMemory_表有上限且丢掉最久没用的(t *testing.T) {
	m, _ := newTestMemory(t, Rule{Rate: 1, Burst: 1}, 3)
	ctx := context.Background()
	m.Take(ctx, "hot") // hot 用完了它的桶
	hotAllowed := 0
	for i := range 1000 {
		m.Take(ctx, fmt.Sprintf("junk-%d", i))
		if m.Take(ctx, "hot").Allowed { // 一直在用: 始终是最近用过的
			hotAllowed++
		}
		if n := m.Size(); n > 3 {
			t.Fatalf("表里有 %d 个 key, 上限是 3", n)
		}
	}
	// hot 一直在表里, 它的桶没有因为别的 key 被丢掉而重置 (被挤出才会重新拿到一整桶)
	if hotAllowed != 0 {
		t.Errorf("hot 一直在用, 不该被挤出表; 却又放行了 %d 次", hotAllowed)
	}
	// 对照: 最早的 junk 已被挤出, 重新出现时拿到一整桶
	if !m.Take(ctx, "junk-0").Allowed {
		t.Error("junk-0 早被挤出, 重新出现应当放行")
	}
}

// TestMemory_闲置到桶满的键被清掉 不必等表满: 闲置够久的 key 在下一次 Take 时被清掉。
func TestMemory_闲置到桶满的键被清掉(t *testing.T) {
	m, clock := newTestMemory(t, Rule{Rate: 2, Burst: 10}, 100) // 从空到满 5 秒
	ctx := context.Background()
	for i := range 20 {
		m.Take(ctx, fmt.Sprintf("k-%d", i))
	}
	if m.Size() != 20 {
		t.Fatalf("Size = %d, 应为 20", m.Size())
	}
	clock.advance(4 * time.Second)
	m.Take(ctx, "fresh")
	if m.Size() != 21 {
		t.Errorf("还没闲置够 5 秒, 不该清: Size = %d", m.Size())
	}
	clock.advance(time.Second)
	m.Take(ctx, "fresh")
	if m.Size() != 1 {
		t.Errorf("闲置满 5 秒的应当清掉, 只剩 fresh: Size = %d", m.Size())
	}
}

func TestMemory_并发(t *testing.T) {
	m, err := NewMemory(Rule{Rate: 1, Burst: 100}, 50)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				key := "shared"
				if i%2 == 0 {
					key = fmt.Sprintf("g%d-%d", g, i)
				}
				if d := m.Take(context.Background(), key); d.Allowed && key == "shared" {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	// shared 一共 800 次, 测试跑完不到几秒: 放行数不超过突发上限加上这期间补的
	if allowed < 100 || allowed > 110 {
		t.Errorf("shared 放行 %d 次, 应约为突发上限 100", allowed)
	}
	if m.Size() > 50 {
		t.Errorf("Size = %d 超过上限 50", m.Size())
	}
}

func TestRetryAfterHeader(t *testing.T) {
	cases := map[time.Duration]string{
		0:                       "1",
		time.Nanosecond:         "1",
		999 * time.Millisecond:  "1",
		time.Second:             "1",
		1200 * time.Millisecond: "2",
		3 * time.Second:         "3",
	}
	for d, want := range cases {
		if got := RetryAfterHeader(d); got != want {
			t.Errorf("RetryAfterHeader(%v) = %q, 应为 %q", d, got, want)
		}
	}
}

// TestWithRejectionLog 拒绝时记一条固定事件名的日志; 放行不记; 日志自身限速且数着省略的条数。
func TestWithRejectionLog(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	m, _ := newTestMemory(t, Rule{Rate: 1, Burst: 1}, 10)
	l := WithRejectionLog(m, "token-source", logger).(*loggedLimiter)
	gateClock := newFakeClock()
	l.gate.now = gateClock.now
	ctx := context.Background()

	if !l.Take(ctx, "198.51.100.7").Allowed {
		t.Fatal("第一个应当放行")
	}
	if buf.Len() != 0 {
		t.Fatalf("放行不该留痕: %s", buf.String())
	}
	// 连续被拒 25 次: 只记前 10 条 (日志的突发上限), 其余 15 条省略
	for range 25 {
		if l.Take(ctx, "198.51.100.7").Allowed {
			t.Fatal("应当被拒")
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != rejectionLogBurst {
		t.Fatalf("记了 %d 条, 应为 %d 条", len(lines), rejectionLogBurst)
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"event": EventRejected, "limit": "token-source", "key": "198.51.100.7", "retry_after": "1", "level": "WARN"} {
		if first[k] != want {
			t.Errorf("%s = %v, 应为 %v", k, first[k], want)
		}
	}
	// 过一秒, 日志补回一条额度: 下一条带上省略的 15 条
	buf.Reset()
	gateClock.advance(time.Second)
	l.Take(ctx, "198.51.100.7")
	var next map[string]any
	if err := json.Unmarshal(buf.Bytes(), &next); err != nil {
		t.Fatalf("应当再记一条: %v (%q)", err, buf.String())
	}
	if next["suppressed"] != float64(15) {
		t.Errorf("suppressed = %v, 应为 15", next["suppressed"])
	}
}
