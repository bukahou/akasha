package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// gatedPeek 读 (dim, key) 时先读、再等到 n 个读都到了才交回 (同一时刻到达的一批读到的都是同一个旧值)。
type gatedPeek struct {
	localaccount.CounterStore
	dim     localaccount.CounterDimension
	key     string
	n       int
	mu      sync.Mutex
	arrived int
	open    chan struct{}
}

func (g *gatedPeek) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	st, err := g.CounterStore.PeekCounter(ctx, dim, key)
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
		return localaccount.CounterState{}, errors.New("等齐超时")
	}
}

// 同一地址同时到达的一批找回 (都读到同一个旧计数): 只发出一封 (同一用途的间隔是 60 秒), 其余被限。
func TestRecovery_同时到达的一批只发一封(t *testing.T) {
	const n = 20
	h := newHarness(t, func(c *localaccount.Config) {
		c.LoginCounters = &gatedPeek{CounterStore: c.LoginCounters, dim: localaccount.CounterSendAddress,
			key: "send:recover_password:alice@example.com", n: n, open: make(chan struct{})}
	})
	h.user("alice", "alice@example.com", strongPassword)
	var wg sync.WaitGroup
	var throttled atomic.Int32
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"})
			switch {
			case errors.Is(err, localaccount.CodeThrottled):
				throttled.Add(1)
			case err != nil:
				t.Errorf("找回: %v", err)
			}
		}()
	}
	wg.Wait()
	h.wait()
	sent := 0
	for _, m := range h.box.all() {
		if m.To == "alice@example.com" {
			sent++
		}
	}
	if sent != 1 || throttled.Load() != n-1 {
		t.Fatalf("同一地址同时到达 %d 次找回: 发出 %d 封、被限 %d 次 (期望 1 封、%d 次)", n, sent, throttled.Load(), n-1)
	}
}

// blockingSender 投递一直挡着, 直到 release 关上; 记同时在投递中的最大数。
type blockingSender struct {
	release  chan struct{}
	inflight atomic.Int32
	peak     atomic.Int32
	sent     atomic.Int32
}

func (b *blockingSender) SendMessage(ctx context.Context, _ messages.Message) error {
	n := b.inflight.Add(1)
	defer b.inflight.Add(-1)
	for {
		p := b.peak.Load()
		if n <= p || b.peak.CompareAndSwap(p, n) {
			break
		}
	}
	select {
	case <-b.release:
		b.sent.Add(1)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func registerMany(t *testing.T, h *harness, n int) {
	t.Helper()
	for i := range n {
		err := h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{
			Username: fmt.Sprintf("user%03d", i), Email: fmt.Sprintf("user%03d@example.com", i)})
		if err != nil {
			t.Fatalf("第 %d 个注册: %v", i, err)
		}
	}
}

func droppedSends(h *harness) int {
	n := 0
	for _, e := range h.ev.list {
		if e.Kind == audit.VerificationSendFailed && strings.Contains(e.Detail, "上限") {
			n++
		}
	}
	return n
}

// 请求之外的投递同时最多 Policy.SendConcurrency 个 (默认 64): 到了上限的那一封不投递, 发 verification.send_failed。
func TestDelivery_同时进行的投递有上限(t *testing.T) {
	for name, c := range map[string]struct {
		limit, requests, want int
	}{
		"默认":   {0, 70, 64},
		"配成 2": {2, 5, 2},
	} {
		t.Run(name, func(t *testing.T) {
			sender := &blockingSender{release: make(chan struct{})}
			h := newHarness(t, func(cfg *localaccount.Config) {
				cfg.Messages = sender
				cfg.SourceKey = nil
				cfg.Policy.SendConcurrency = c.limit
			})
			registerMany(t, h, c.requests)
			deadline := time.Now().Add(10 * time.Second)
			for int(sender.inflight.Load()) < c.want && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			h.ev.mu.Lock()
			dropped := droppedSends(h)
			h.ev.mu.Unlock()
			close(sender.release)
			h.wait()
			if int(sender.peak.Load()) != c.want || int(sender.sent.Load()) != c.want || dropped != c.requests-c.want {
				t.Fatalf("同时在投递中最多 %d 封、发出 %d 封、因上限没投递 %d 封 (期望 %d、%d、%d)",
					sender.peak.Load(), sender.sent.Load(), dropped, c.want, c.want, c.requests-c.want)
			}
		})
	}
}
