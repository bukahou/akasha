package attempts

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedStore 读 (dim, key) 时先读、再等到 n 个读都到了才交回: 同一时刻到达的一批请求读到的都是同一个旧值。
// 另记清零的次数。
type gatedStore struct {
	*fakeStore
	dim     Dimension
	key     string
	n       int
	mu      sync.Mutex
	arrived int
	open    chan struct{}
	resets  atomic.Int32
}

func newGatedStore(base *fakeStore, dim Dimension, key string, n int) *gatedStore {
	return &gatedStore{fakeStore: base, dim: dim, key: key, n: n, open: make(chan struct{})}
}

func (g *gatedStore) PeekCounter(ctx context.Context, dim Dimension, key string) (State, error) {
	st, err := g.fakeStore.PeekCounter(ctx, dim, key)
	if dim != g.dim || key != g.key {
		return st, err
	}
	g.mu.Lock()
	g.arrived++
	if g.arrived == g.n {
		close(g.open)
	}
	g.mu.Unlock()
	select {
	case <-g.open:
		return st, err
	case <-time.After(10 * time.Second):
		return State{}, errors.New("等齐超时")
	}
}

func (g *gatedStore) ResetCounter(ctx context.Context, dim Dimension, key string) error {
	g.resets.Add(1)
	return g.fakeStore.ResetCounter(ctx, dim, key)
}

// burst n 个请求同时到达 (同一时刻 now), 第 i 个用 addr(i)、src(i); 交回放行的个数与被拒时说的维度。
func burst(t *testing.T, store Store, limits SendLimits, n int, now time.Time, addr, src func(i int) string) (int, map[Dimension]int) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed, dims := 0, map[Dimension]int{}
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := AllowSend(context.Background(), store, limits, "recover_password", addr(i), src(i), now)
			mu.Lock()
			defer mu.Unlock()
			if len(d.StoreErrs) > 0 {
				t.Errorf("计数存储出错: %v", d.StoreErrs)
			}
			if d.Allowed {
				allowed++
			} else {
				dims[d.Dimension]++
			}
		}()
	}
	wg.Wait()
	return allowed, dims
}

func same(s string) func(int) string { return func(int) string { return s } }
func numbered(prefix string) func(int) string {
	return func(i int) string { return prefix + strconv.Itoa(i) }
}

// loose 各维都宽到不起作用的限量 (每个用例只收紧要测的那一维)。
func loose() SendLimits {
	w := Window{Limit: 1000, Window: time.Hour}
	return SendLimits{PerAddress: w, PerAddressDaily: w, PerAccountDaily: w, PerSource: w, Global: w}
}

// 同一时刻到达的一批 (都读到同一个旧值): 每一维放行的个数都不超过它的上限; 有冷却的那一维只放行一个。
func TestAllowSend_同时到达的一批按计数之后的值判(t *testing.T) {
	const n = 20
	addr := "a@example.com"
	cases := []struct {
		name      string
		tighten   func(*SendLimits)
		dim       Dimension
		key       string
		addr, src func(int) string
		want      int
	}{
		{"地址_带冷却", func(l *SendLimits) { l.PerAddress = Window{Limit: 3, Window: 10 * time.Minute, Cooldown: time.Minute} },
			DimSendAddress, SendKeyAddress("recover_password", addr), same(addr), numbered("203.0.113."), 1},
		{"地址_不带冷却", func(l *SendLimits) { l.PerAddress = Window{Limit: 3, Window: 10 * time.Minute} },
			DimSendAddress, SendKeyAddress("recover_password", addr), same(addr), numbered("203.0.113."), 3},
		{"地址每天", func(l *SendLimits) { l.PerAddressDaily = Window{Limit: 10, Window: 24 * time.Hour} },
			DimSendAddress, SendKeyAddressDaily(addr), same(addr), numbered("203.0.113."), 10},
		{"账号每天", func(l *SendLimits) {
			l.PerAccountDaily, l.AccountKey = Window{Limit: 6, Window: 24 * time.Hour}, "\x00account:u1"
		}, DimSendAddress, SendKeyAddressOwnDaily("recover_password", "\x00account:u1"), numbered("\x00device:"), numbered("203.0.113."), 6},
		{"来源", func(l *SendLimits) { l.PerSource = Window{Limit: 5, Window: time.Hour} },
			DimSendSource, SendKeySource("203.0.113.9"), numbered("u@example.com#"), same("203.0.113.9"), 5},
		{"全站", func(l *SendLimits) { l.Global = Window{Limit: 7, Window: time.Hour} },
			DimSendGlobal, SendKeyGlobal, numbered("u@example.com#"), numbered("198.51.100."), 7},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			limits := loose()
			c.tighten(&limits)
			store := newGatedStore(newFakeStore(), c.dim, c.key, n)
			allowed, dims := burst(t, store, limits, n, base, c.addr, c.src)
			if allowed != c.want || dims[c.dim] != n-c.want {
				t.Fatalf("同时到达 %d 个: 放行 %d 个 (期望 %d), 被拒的维 %v", n, allowed, c.want, dims)
			}
		})
	}
}

// 窗口刚过时同时到达的一批: 不清零 (各自清掉别人的计数、都当成新窗口的第一次), 新的一段照样按上限放行。
func TestAllowSend_窗口刚过时同时到达的一批(t *testing.T) {
	const n = 20
	addr := "a@example.com"
	key := SendKeyAddress("recover_password", addr)
	for name, c := range map[string]struct {
		w    Window
		want int
	}{
		"不带冷却": {Window{Limit: 3, Window: 10 * time.Minute}, 3},
		"带冷却":  {Window{Limit: 3, Window: 10 * time.Minute, Cooldown: time.Minute}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			limits := loose()
			limits.PerAddress = c.w
			fs := newFakeStore()
			for i := range 3 {
				if _, err := fs.BumpCounter(context.Background(), DimSendAddress, key, base.Add(-11*time.Minute+time.Duration(i)*time.Minute), Decay{}); err != nil {
					t.Fatal(err)
				}
			}
			store := newGatedStore(fs, DimSendAddress, key, n)
			allowed, dims := burst(t, store, limits, n, base, same(addr), numbered("203.0.113."))
			if allowed != c.want {
				t.Fatalf("窗口刚过时同时到达 %d 个: 放行 %d 个 (期望 %d), 被拒的维 %v", n, allowed, c.want, dims)
			}
			if r := store.resets.Load(); r != 0 {
				t.Fatalf("判定里清零了 %d 次 (清零与计数之间别人的计数会被清掉)", r)
			}
		})
	}
}

// 冷却期内被拒的重试不计数: 不占这个窗口的名额, 也不把冷却往后推。
func TestAllowSend_冷却期内重试不占名额(t *testing.T) {
	store := newFakeStore()
	limits := loose()
	limits.PerAddress = Window{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second}
	ctx := context.Background()
	allow := func(at time.Duration) SendDecision {
		return AllowSend(ctx, store, limits, "register", "a@example.com", "203.0.113.1", base.Add(at))
	}
	if !allow(0).Allowed {
		t.Fatal("第一次应当放行")
	}
	for i := range 5 {
		if d := allow(time.Duration(10*(i+1)) * time.Second); d.Allowed {
			t.Fatalf("冷却期内第 %d 次重试放行了", i+1)
		}
	}
	if d := allow(61 * time.Second); !d.Allowed {
		t.Fatalf("冷却 (从第一次放行算) 过后应当放行: %+v", d)
	}
	if d := allow(122 * time.Second); !d.Allowed {
		t.Fatalf("冷却期内的重试占了名额: 第 3 次被拒 %+v", d)
	}
}

// 窗口一段接一段地排 (从第一次计数起): 第 1 段的名额与第 0 段分开, 被拒时说的是这一段还剩多久。
func TestAllowSend_窗口按段排(t *testing.T) {
	store := newFakeStore()
	limits := loose()
	limits.PerAddress = Window{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second}
	ctx := context.Background()
	allow := func(at time.Duration) SendDecision {
		return AllowSend(ctx, store, limits, "register", "a@example.com", "203.0.113.1", base.Add(at))
	}
	for _, at := range []time.Duration{0, 2 * time.Minute, 4 * time.Minute, 11 * time.Minute, 12 * time.Minute, 13 * time.Minute} {
		if d := allow(at); !d.Allowed {
			t.Fatalf("%s: 应当放行 (第 0 段与第 1 段各 3 次): %+v", at, d)
		}
	}
	if d := allow(14 * time.Minute); d.Allowed || d.RetryAfter != 6*time.Minute {
		t.Fatalf("第 1 段 (10–20 分) 的第 4 次应当被拒、说还剩 6 分钟: %+v", d)
	}
	if d := allow(20 * time.Minute); !d.Allowed {
		t.Fatalf("第 2 段开始应当放行: %+v", d)
	}
}

// holdFirstBump 给 key 的第一次自增 (自增之后是 first) 做完之后, 等 release 关上才交回: 冷却的胜者最后一个去计这一段。
type holdFirstBump struct {
	*gatedStore
	first   int
	release chan struct{}
}

func (h *holdFirstBump) BumpCounter(ctx context.Context, dim Dimension, key string, now time.Time, decay Decay) (State, error) {
	st, err := h.gatedStore.BumpCounter(ctx, dim, key, now, decay)
	if dim == h.dim && key == h.key && st.Count == h.first {
		select {
		case <-h.release:
		case <-time.After(10 * time.Second):
			return State{}, errors.New("等待超时")
		}
	}
	return st, err
}

// 窗口刚过、带冷却, 同时到达的一批里冷却输了的先返回, 赢了的最后才计这一段: 输家不占这一段的名额, 赢家照样放行。
func TestAllowSend_冷却输了不占这一段的名额(t *testing.T) {
	const n = 20
	addr := "a@example.com"
	key := SendKeyAddress("recover_password", addr)
	limits := loose()
	limits.PerAddress = Window{Limit: 3, Window: 10 * time.Minute, Cooldown: time.Minute}
	fs := newFakeStore()
	for i := range 3 {
		if _, err := fs.BumpCounter(context.Background(), DimSendAddress, key, base.Add(-11*time.Minute+time.Duration(i)*time.Minute), Decay{}); err != nil {
			t.Fatal(err)
		}
	}
	store := &holdFirstBump{gatedStore: newGatedStore(fs, DimSendAddress, key, n), first: 4, release: make(chan struct{})}
	results := make(chan SendDecision, n)
	for i := range n {
		go func() {
			results <- AllowSend(context.Background(), store, limits, "recover_password", addr, "203.0.113."+strconv.Itoa(i), base)
		}()
	}
	allowed := 0
	for i := range n {
		if i == n-1 {
			close(store.release)
		}
		select {
		case d := <-results:
			if d.Allowed {
				allowed++
			}
		case <-time.After(15 * time.Second):
			t.Fatal("等不到结果")
		}
	}
	if allowed != 1 {
		t.Fatalf("放行 %d 个, 期望赢了冷却的那一个", allowed)
	}
}
