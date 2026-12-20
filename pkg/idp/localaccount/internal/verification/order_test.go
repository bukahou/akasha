package verification

import (
	"context"
	"sync"
	"testing"
	"time"
)

// staleStore FindPendingCode 读出的行 (尝试次数都是同一个旧值) 等到 n 个调用都到了才一起返回:
// 同一时刻到达的一批猜测。
type staleStore struct {
	*fakeStore
	n       int
	mu      sync.Mutex
	arrived int
	open    chan struct{}
}

func (s *staleStore) FindPendingCode(ctx context.Context, purpose, subject string) (Record, []byte, bool, error) {
	rec, hash, found, err := s.fakeStore.FindPendingCode(ctx, purpose, subject)
	s.mu.Lock()
	s.arrived++
	if s.arrived == s.n {
		close(s.open)
	}
	s.mu.Unlock()
	select {
	case <-s.open:
	case <-time.After(10 * time.Second):
	}
	return rec, hash, found, err
}

// verifyBatch 一批并发的错码, 返回其中被比对过的次数 (原因是 Mismatch, 或把这一行试到上限的那一次)。
func verifyBatch(t *testing.T, c *Codes, store *staleStore, n int) int {
	t.Helper()
	store.mu.Lock()
	store.n, store.arrived, store.open = n, 0, make(chan struct{})
	store.mu.Unlock()
	var compared int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Verify(context.Background(), "recover_password", "u1", "000000x")
			if reasonOf(err) == ReasonMismatch {
				mu.Lock()
				compared++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return compared
}

// 一批并发的猜码都读到「试了 0 次」: 先占名额、后比对 ⇒ 只有按行上限内的那几次被比对。
func TestVerify_一批并发的猜码只比对上限内的(t *testing.T) {
	store := &staleStore{fakeStore: newFakeStore()}
	c := newCodes(t, store, 5, nil)
	ctx := context.Background()
	code, _ := c.Issue(ctx, "recover_password", "u1", "")
	// 4 次 Mismatch + 第 5 次把这一行试到上限 (原因 Exhausted, 也比对过) = 上限内的 5 次; 其余 15 次不比对
	if got := verifyBatch(t, c, store, 20); got != 4 {
		t.Fatalf("按行上限 5: 20 次并发的猜码里报 Mismatch 的应有 4 次, 得到 %d", got)
	}
	store.n = 1 << 30
	if _, err := c.Verify(ctx, "recover_password", "u1", code); reasonOf(err) != ReasonExhausted {
		t.Fatalf("这一行已被 20 次猜测试过, 正确的码不应通过, 得到 %v", err)
	}
}

// 跨重发的累计同理。
func TestVerify_一批并发的猜码只比对累计上限内的(t *testing.T) {
	store := &staleStore{fakeStore: newFakeStore()}
	failures := newFakeFailures()
	c, err := NewCodes(Options{Store: store, Current: testPepper, TTL: 10 * time.Minute, MaxAttempts: 100,
		Failures: failures, FailureLimit: 3, FailureWindow: 24 * time.Hour, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	code, _ := c.Issue(ctx, "recover_password", "u1", "")
	if got := verifyBatch(t, c, store, 20); got != 2 {
		t.Fatalf("累计上限 3: 20 次并发的猜码里报 Mismatch 的应有 2 次 (第 3 次报 Exhausted), 得到 %d", got)
	}
	store.n = 1 << 30
	if _, err := c.Verify(ctx, "recover_password", "u1", code); reasonOf(err) != ReasonExhausted {
		t.Fatalf("累计已到上限, 正确的码不应通过, 得到 %v", err)
	}
}
