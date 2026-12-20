package localaccount_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// resetSpy 记码的累计失败被清零的次数。
type resetSpy struct {
	localaccount.CounterStore
	resets atomic.Int32
}

func (s *resetSpy) ResetCounter(ctx context.Context, dim localaccount.CounterDimension, key string) error {
	if dim == localaccount.CounterCodeFailures {
		s.resets.Add(1)
	}
	return s.CounterStore.ResetCounter(ctx, dim, key)
}

// 码的跨重发累计过了窗口也不清零 (清零与计数之间并发的猜码会互相清掉对方的计数): 新的一段从 1 起计
// (上一段的 9 次不带过来), 只有认领成功才清零。
func TestCodes_累计失败过了窗口不清零(t *testing.T) {
	var spy *resetSpy
	h := newHarness(t, func(c *localaccount.Config) {
		spy = &resetSpy{CounterStore: c.LoginCounters}
		c.LoginCounters = spy
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	startRecovery := func() string {
		t.Helper()
		if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
			t.Fatal(err)
		}
		return h.codeFor("alice@example.com")
	}
	guess := func(code string) (*localaccount.Step, error) {
		return h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "a brand new passphrase"})
	}
	// 上一段错 9 次 (每个码最多试 5 次, 用两个码), 离累计上限 10 只差一次
	for _, n := range []int{5, 4} {
		startRecovery()
		for range n {
			if _, err := guess("000000"); !errors.Is(err, localaccount.CodeInvalidCode) {
				t.Fatalf("猜错: %v", err)
			}
		}
		h.clk.advance(61 * time.Second)
	}
	h.clk.advance(25 * time.Hour)
	code := startRecovery()
	if _, err := guess("000000"); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("过了窗口再猜错: %v", err)
	}
	if n := spy.resets.Load(); n != 0 {
		t.Fatalf("猜码时清零了累计 %d 次", n)
	}
	step, err := guess(code)
	mustDone(t, step, err, id)
	if n := spy.resets.Load(); n != 1 {
		t.Fatalf("认领成功应清零一次, 得到 %d 次", n)
	}
}
