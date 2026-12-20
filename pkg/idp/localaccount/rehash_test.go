package localaccount_test

import (
	"context"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// interleavedPasswords LoadPassword 读出记录之后、返回之前跑一次 then (另一个请求在这期间改了口令)。
type interleavedPasswords struct {
	localaccount.PasswordStore
	then func()
	once sync.Once
}

func (p *interleavedPasswords) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	rec, err := p.PasswordStore.LoadPassword(ctx, id)
	if p.then != nil && id != "" {
		p.once.Do(p.then)
	}
	return rec, err
}

// 登录成功时的就地升级只在存的仍是核对过的那个哈希时写: 校验期间本人改了口令, 升级不得把旧口令写回去。
func TestSignIn_就地升级不覆盖并发的改口令(t *testing.T) {
	var ip *interleavedPasswords
	h := newHarness(t, func(c *localaccount.Config) {
		ip = &interleavedPasswords{PasswordStore: c.Passwords}
		c.Passwords = ip
		c.Policy.Password.LegacyBcryptCost = bcrypt.MinCost
	})
	oldHash, _ := bcrypt.GenerateFromPassword([]byte("old leaked passphrase"), bcrypt.MinCost)
	id := h.dir.add("alice", "alice@example.com", true, string(oldHash))
	newHash, err := localaccount.HashPasswordForTest(context.Background(), h.a, strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	ip.then = func() {
		_ = h.dir.SavePassword(context.Background(), id, localaccount.PasswordRecord{Hash: newHash, ChangedAt: h.clk.now()})
	}
	step, err := h.signIn("alice", "old leaked passphrase")
	mustDone(t, step, err, id)
	if ev, ok := h.ev.find(audit.PasswordRehashFailed); !ok || ev.Reason != "password_changed" {
		t.Fatalf("没写的升级应发 password.rehash_failed (password_changed): %+v", ev)
	}
	ip.then = nil
	step, err = h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	if _, err := h.signIn("alice", "old leaked passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
		t.Fatalf("旧口令复活了: %v", err)
	}
	// 没有并发的改口令时照常升级
	other := h.dir.add("bob", "", false, string(oldHash))
	step, err = h.signIn("bob", "old leaked passphrase")
	mustDone(t, step, err, other)
	if !h.ev.has(audit.PasswordRehashed) || h.dir.password(other).Hash == string(oldHash) {
		t.Fatal("存量 bcrypt 应升级")
	}
}
