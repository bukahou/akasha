package localaccount_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
)

// callCounter 数请求路径上的存储调用 (SQL 后端上每次是一次往返: 次数不同, 耗时就不同)。
type callCounter struct{ n atomic.Int32 }

func (c *callCounter) hit()        { c.n.Add(1) }
func (c *callCounter) take() int32 { return c.n.Swap(0) }

type countedUsers struct {
	localaccount.UserReader
	c *callCounter
}

func (u countedUsers) GetLocalUser(ctx context.Context, id account.UserID) (*account.User, error) {
	u.c.hit()
	return u.UserReader.GetLocalUser(ctx, id)
}

type countedIdentifiers struct {
	localaccount.IdentifierStore
	c *callCounter
}

func (s countedIdentifiers) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	s.c.hit()
	return s.IdentifierStore.FindByIdentifier(ctx, id)
}

func (s countedIdentifiers) ListIdentifiers(ctx context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	s.c.hit()
	return s.IdentifierStore.ListIdentifiers(ctx, id)
}

type countedPasswords struct {
	localaccount.PasswordStore
	c *callCounter
}

func (p countedPasswords) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	p.c.hit()
	return p.PasswordStore.LoadPassword(ctx, id)
}

type countedCodes struct {
	localaccount.CodeStore
	c *callCounter
}

func (s countedCodes) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	s.c.hit()
	return s.CodeStore.FindPendingCode(ctx, purpose, subject)
}

func (s countedCodes) BumpCodeAttempts(ctx context.Context, id string) (int, error) {
	s.c.hit()
	return s.CodeStore.BumpCodeAttempts(ctx, id)
}

type countedCounters struct {
	localaccount.CounterStore
	c *callCounter
}

func (s countedCounters) PeekCounter(ctx context.Context, d localaccount.CounterDimension, k string) (localaccount.CounterState, error) {
	s.c.hit()
	return s.CounterStore.PeekCounter(ctx, d, k)
}

func (s countedCounters) BumpCounter(ctx context.Context, d localaccount.CounterDimension, k string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	s.c.hit()
	return s.CounterStore.BumpCounter(ctx, d, k, now, decay)
}

// 不变量: 请求路径上的存储调用次数不随「账号在不在」而变 (比耗时测试稳: 内存替身上耗时为零, 次数照样数得出)。
// 每一对里两边都是失败的请求 (口令不对 / 码不对), 只差在登录名、地址有没有对应的账号。
func TestLookups_调用次数不随账号在不在而变(t *testing.T) {
	calls := &callCounter{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Users = countedUsers{c.Users, calls}
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.Passwords = countedPasswords{c.Passwords, calls}
		c.Codes = countedCodes{c.Codes, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
	})
	h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	pairs := []struct {
		name string
		run  func(existing bool)
	}{
		{"口令登录", func(existing bool) {
			name := map[bool]string{true: "alice", false: "nobody"}[existing]
			_, _ = h.signIn(name, "not-the-password")
		}},
		{"找回完成", func(existing bool) {
			addr := map[bool]string{true: "alice@example.com", false: "nobody@example.com"}[existing]
			_, _ = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: addr, Code: "000000", NewPassword: strongPassword})
		}},
		{"凭设定码设口令", func(existing bool) {
			name := map[bool]string{true: "alice", false: "nobody"}[existing]
			_, _ = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: name, Code: "AAAA", Password: strongPassword})
		}},
	}
	for _, p := range pairs {
		calls.take()
		p.run(true)
		existing := calls.take()
		p.run(false)
		missing := calls.take()
		if existing != missing || existing == 0 {
			t.Errorf("%s: 账号在 %d 次、不在 %d 次存储调用", p.name, existing, missing)
		}
	}
}

// 找回完成与凭设定码设口令按来源限次: 同一来源的码不对 (含「根本没有」的码) 合计到来源门槛之后一律被限。
func TestLookups_凭码设口令按来源限次(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	threshold := h.a.ThrottleRules().SourceThreshold
	for i := range threshold {
		_, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "nobody@example.com", Code: "000000", NewPassword: strongPassword})
		if localaccount.CodeOf(err) != localaccount.CodeInvalidCode {
			t.Fatalf("第 %d 次: %v", i+1, err)
		}
	}
	_, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "nobody", Code: "AAAA", Password: strongPassword})
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("应是来源维度: %+v", e)
	}
	if _, err := h.signIn("nobody", "x"); localaccount.CodeOf(err) != localaccount.CodeThrottled {
		t.Fatalf("与登录共用来源维度: %v", err)
	}
	h.source = "203.0.113.200"
	_, err = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "nobody@example.com", Code: "000000", NewPassword: strongPassword})
	if localaccount.CodeOf(err) != localaccount.CodeInvalidCode {
		t.Fatalf("换一个来源不受影响: %v", err)
	}
}

// 测试替身 (应用的用户表) 守 IdentifierStore 的约定: 跑一遍契约。
func TestFixture_标识存储过契约(t *testing.T) {
	localaccounttest.RunIdentifierStore(t, func(*testing.T) localaccounttest.IdentifierFixture {
		d := newDirectory()
		return localaccounttest.IdentifierFixture{Store: d, Seed: func(_ context.Context, username, email string, verified bool) (account.UserID, error) {
			return d.add(username, email, verified, ""), nil
		}}
	})
}

// 测试替身的口令列守 PasswordStore 的约定: 跑一遍契约。
func TestFixture_口令存储过契约(t *testing.T) {
	localaccounttest.RunPasswordStore(t, func(*testing.T) localaccounttest.PasswordFixture {
		d := newDirectory()
		return localaccounttest.PasswordFixture{Store: d, Seed: func(context.Context) (account.UserID, error) { return d.add("", "", false, ""), nil }}
	})
}
