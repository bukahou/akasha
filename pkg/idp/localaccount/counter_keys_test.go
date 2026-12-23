package localaccount_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// keyRecorder 记下交给计数存储的每一个键。
type keyRecorder struct {
	localaccount.CounterStore
	mu   sync.Mutex
	keys []string
}

func (r *keyRecorder) note(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, key)
}

func (r *keyRecorder) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	r.note(key)
	return r.CounterStore.PeekCounter(ctx, dim, key)
}

func (r *keyRecorder) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	r.note(key)
	return r.CounterStore.BumpCounter(ctx, dim, key, now, decay)
}

func (r *keyRecorder) ResetCounter(ctx context.Context, dim localaccount.CounterDimension, key string) error {
	r.note(key)
	return r.CounterStore.ResetCounter(ctx, dim, key)
}

// 超长的登录名: 交给计数存储的键不超过 MaxCounterKeyBytes (换成摘要), 照样按原文分桶 —— 两个只差最后一个字节的
// 长登录名是两个计数, 一个被锁不影响另一个。
func TestCounters_超长的键交给存储之前换成摘要(t *testing.T) {
	var rec *keyRecorder
	h := newHarness(t, func(c *localaccount.Config) {
		rec = &keyRecorder{CounterStore: c.LoginCounters}
		c.LoginCounters = rec
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
	})
	long := strings.Repeat("あ", 300) // 900 字节
	for range 10 {
		_, _ = h.signIn(long+"a", "wrong password!")
	}
	if _, err := h.signIn(long+"a", "wrong password!"); localaccount.CodeOf(err) != localaccount.CodeThrottled {
		t.Fatalf("长登录名错到门槛之后应被限: %v", err)
	}
	if _, err := h.signIn(long+"b", "wrong password!"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
		t.Fatalf("只差最后一个字节的另一个长登录名不该被一起限: %v", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.keys) == 0 {
		t.Fatal("没有记到键")
	}
	for _, k := range rec.keys {
		if len(k) > localaccount.MaxCounterKeyBytes {
			t.Fatalf("交给存储的键 %d 字节, 上限 %d", len(k), localaccount.MaxCounterKeyBytes)
		}
	}
	if got := localaccount.BoundCounterKey("short"); got != "short" {
		t.Fatalf("不超长的键原样: %q", got)
	}
	if a, b := localaccount.BoundCounterKey(long+"a"), localaccount.BoundCounterKey(long+"b"); a == b || !strings.HasPrefix(a, "\x00sha256:") {
		t.Fatalf("长键的摘要: %q %q", a, b)
	}
}
