package localaccount_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// gatedCodes 包一层 CodeStore: FindPendingCode 先读出待用的码 (一批请求读到同一个旧的尝试次数), 再等到 n 个调用都到了
// 才一起返回; 带 holdKey 的 ctx 还要等 release 关上 (排在这一批之后才往下走)。n 为 0 时不拦。
type gatedCodes struct {
	localaccount.CodeStore
	mu      sync.Mutex
	n       int
	arrived int
	open    chan struct{}
	release chan struct{}
}

func (g *gatedCodes) arm(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n, g.arrived, g.open, g.release = n, 0, make(chan struct{}), make(chan struct{})
}

func (g *gatedCodes) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	rec, hash, found, err := g.CodeStore.FindPendingCode(ctx, purpose, subject)
	g.mu.Lock()
	if g.n == 0 {
		g.mu.Unlock()
		return rec, hash, found, err
	}
	g.arrived++
	if g.arrived == g.n {
		close(g.open)
	}
	open, release := g.open, g.release
	g.mu.Unlock()
	waits := []chan struct{}{open}
	if ctx.Value(holdKey{}) != nil {
		waits = append(waits, release)
	}
	for _, ch := range waits {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
		}
	}
	return rec, hash, found, err
}

// gatedPasswords 包一层 PasswordStore: arm 之后, LoadPassword 先读出口令, 再等到 n 个调用都到了才一起返回。saves 数
// SavePassword 被调了几次 (写没写成都算)。
type gatedPasswords struct {
	localaccount.PasswordStore
	saves atomic.Int32
	mu    sync.Mutex
	n     int
	open  chan struct{}
}

func (g *gatedPasswords) arm(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n, g.open = n, make(chan struct{})
}

func (g *gatedPasswords) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	g.saves.Add(1)
	return g.PasswordStore.SavePassword(ctx, id, oldHash, rec)
}

func (g *gatedPasswords) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	rec, err := g.PasswordStore.LoadPassword(ctx, id)
	g.mu.Lock()
	open := g.open
	if g.n > 0 {
		if g.n--; g.n == 0 {
			close(open)
		}
	}
	g.mu.Unlock()
	if open != nil {
		select {
		case <-open:
		case <-time.After(10 * time.Second):
		}
	}
	return rec, err
}

// 同一个码并发用两次: 先认领、后写入 ⇒ 只有一方成功 (另一方 invalid_code, 什么都没写)。两方都验过了码、都读到换之前的
// 口令, 才往下走 (否则慢的一方会先因为口令已换被拒, 走不到认领)。
func TestCodes_同一个码并发只能用一次(t *testing.T) {
	var gp *gatedPasswords
	h := newHarness(t, func(c *localaccount.Config) {
		gp = &gatedPasswords{PasswordStore: c.Passwords}
		c.Passwords = gp
	})
	h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	gp.arm(2)
	var ok, invalid atomic.Int32
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: fmt.Sprintf("brand new passphrase %d", i)})
			switch {
			case err == nil && step.State == localaccount.StepDone:
				ok.Add(1)
			case localaccount.CodeOf(err) == localaccount.CodeInvalidCode:
				invalid.Add(1)
			default:
				t.Errorf("意外的结果: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || invalid.Load() != 1 {
		t.Fatalf("同一个找回码并发两次: 成功 %d 次、码无效 %d 次 (应各 1 次)", ok.Load(), invalid.Load())
	}
	if !h.ev.has("verification.consume_failed") {
		t.Fatal("认领输了的一方应发 verification.consume_failed")
	}
	// 先认领、后写入: 认领输了的一方走不到写口令那一步
	if n := gp.saves.Load(); n != 1 {
		t.Fatalf("写口令被调了 %d 次, 应为 1 次", n)
	}
}

// 一批并发的猜码都读到「试了 0 次」: 先占名额、后比对 ⇒ 之后到达的正确码不再通过。
func TestCodes_一批并发的猜码(t *testing.T) {
	const wrong = 20
	var gc *gatedCodes
	h := newHarness(t, func(c *localaccount.Config) {
		gc = &gatedCodes{CodeStore: c.Codes}
		c.Codes = gc
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	gc.arm(wrong + 1)
	var wrongDone sync.WaitGroup
	for i := range wrong {
		wrongDone.Add(1)
		go func() {
			defer wrongDone.Done()
			guess := fmt.Sprintf("%06d", (i*7919+13)%1000000)
			if guess == code {
				guess = "999999"
			}
			_, _ = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: guess, NewPassword: "attacker chosen passphrase"})
		}()
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.a.Recovery.Complete(context.WithValue(ctx, holdKey{}, true), localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "attacker chosen passphrase"})
		done <- err
	}()
	wrongDone.Wait()
	close(gc.release)
	if err := <-done; localaccount.CodeOf(err) != localaccount.CodeInvalidCode {
		t.Fatalf("一个码已被 %d 次猜测试过 (按行上限 5、累计上限 10), 之后到达的正确码应无效, 得到 %v", wrong, err)
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}
