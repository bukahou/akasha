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
		h.dir.setPassword(id, localaccount.PasswordRecord{Hash: newHash, ChangedAt: h.clk.now()})
	}
	_, err = h.signIn("alice", "old leaked passphrase")
	wantCode(t, err, localaccount.CodeInvalidCredentials) // 核对期间换掉的口令也不算数
	if ev, ok := h.ev.find(audit.PasswordRehashFailed); !ok || ev.Reason != "password_changed" {
		t.Fatalf("没写的升级应发 password.rehash_failed (password_changed): %+v", ev)
	}
	ip.then = nil
	step, err := h.signIn("alice", strongPassword)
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

// upgradeRace 包一层 PasswordStore: 就地升级之前先等 n 个登录都读过口令 (两次登录都凭升级之前的那一份)。
type upgradeRace struct {
	localaccount.PasswordStore
	both sync.WaitGroup
}

func (u *upgradeRace) UpgradePasswordHash(ctx context.Context, id account.UserID, oldHash, newHash string) (bool, error) {
	u.both.Done()
	u.both.Wait()
	return u.PasswordStore.UpgradePasswordHash(ctx, id, oldHash, newHash)
}

// 存量哈希的账号同时登录两次 (连点): 只有一次升级写得进去, 但两次的口令都对、口令也没换过 —— 两次都走得完、都建得了会话。
func TestSignIn_存量哈希同时登录两次(t *testing.T) {
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	race := &upgradeRace{}
	h, _ := newSessionHarness(t, func(c *localaccount.Config) {
		race.PasswordStore, c.Passwords = c.Passwords, race
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return []localaccount.RequiredAction{acceptTerms}, nil
		}
	})
	id := h.dir.add("bob", "bob@example.com", true, string(legacy))
	race.both.Add(2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			step, err := h.signIn("bob", strongPassword)
			if err != nil || step.State != localaccount.StepNeedAction {
				t.Errorf("登录: %+v (%v)", step, err)
				return
			}
			if step, err = h.resolve(step.Flow, localaccount.ActionCompleted(acceptTerms)); err != nil {
				t.Errorf("待办走不完: %v", err)
				return
			}
			if _, err := h.a.Sessions.Start(context.Background(), localaccount.SessionStart{Auth: *step.Done}); err != nil {
				t.Errorf("建不了会话: %v", err)
			}
		})
	}
	wg.Wait()
	if h.dir.password(id).Hash == string(legacy) {
		t.Fatal("存量哈希应已升级 (这条测试的前提)")
	}
	if h.ev.has("password.rehash_failed") {
		t.Error("另一次登录已经升级过, 不是口令换了: 不该报升级失败")
	}
}
