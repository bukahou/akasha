package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// sessionHooks 包一层 SessionStore: CreateSession 写完之后跑一次 then; RevokeUserSessions 踢之前跑一次 beforeRevoke;
// ReissueSession (宽限期内再发) 换完之后跑一次 afterReissue。
type sessionHooks struct {
	localaccount.SessionStore
	then, beforeRevoke, afterReissue func()
}

func (s *sessionHooks) ReissueSession(ctx context.Context, id string, prevHash []byte, next localaccount.RefreshHashes, expiresAt, now time.Time) (localaccount.SessionRecord, bool, error) {
	rec, ok, err := s.SessionStore.ReissueSession(ctx, id, prevHash, next, expiresAt, now)
	runOnce(&s.afterReissue)
	return rec, ok, err
}

func (s *sessionHooks) RevokeUserSessions(ctx context.Context, id account.UserID) (int, error) {
	runOnce(&s.beforeRevoke)
	return s.SessionStore.RevokeUserSessions(ctx, id)
}

func (s *sessionHooks) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	out, err := s.SessionStore.CreateSession(ctx, rec, refresh)
	runOnce(&s.then)
	return out, err
}

// 登录走完之后、建好会话之前口令换过 (或被去掉): 那次登录凭的是旧口令, 会话建不成 —— 换口令时踢会话踢不到还没建的这一条。
func TestSessions_登录之后口令换过建不了会话(t *testing.T) {
	const fresh = "the owner's new passphrase"
	ctx := context.Background()
	for name, move := range map[string]func(h *harness, id account.UserID){
		"本人改口令": func(h *harness, id account.UserID) {
			if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
				h.t.Error(err)
			}
		},
		"管理员立即去掉口令": func(h *harness, id account.UserID) { h.revokeNow(id) },
	} {
		for when, during := range map[string]bool{"建会话之前": false, "会话刚写进去": true} {
			t.Run(name+"/"+when, func(t *testing.T) {
				hook := &sessionHooks{}
				h, _ := newSessionHarness(t, func(c *localaccount.Config) { hook.SessionStore, c.Sessions = c.Sessions, hook })
				id := h.user("alice", "alice@example.com", strongPassword)
				step, err := h.signIn("alice", strongPassword)
				auth := mustDone(t, step, err, id)
				if during {
					hook.then = func() { move(h, id) }
				} else {
					move(h, id)
				}
				h.ev.reset()
				tok, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: *auth})
				if err == nil {
					t.Fatalf("凭旧口令的登录建成了会话: %+v", tok.Session)
				}
				wantCode(t, err, localaccount.CodeInvalidCredentials)
				h.ev.wantStaleRejected(t, id, "session_start")
				if list, err := h.a.Sessions.List(ctx, id); err != nil || len(list) != 0 {
					t.Fatalf("留下了 %d 条会话 (%v)", len(list), err)
				}
			})
		}
	}
}

// 对照: 口令没被别人动过时照常建会话 —— 登录、设完口令直接登录 (找回)、流程里自己改了口令, 与应用自己拼的认证结果。
func TestSessions_口令没被别人动过照常建会话(t *testing.T) {
	const mail, fresh = "alice@example.com", "the owner's new passphrase"
	ctx := context.Background()
	for name, signIn := range map[string]func(t *testing.T, h *harness, id account.UserID) localaccount.Authentication{
		"登录": func(t *testing.T, h *harness, id account.UserID) localaccount.Authentication {
			step, err := h.signIn("alice", strongPassword)
			return *mustDone(t, step, err, id)
		},
		"找回": func(t *testing.T, h *harness, id account.UserID) localaccount.Authentication {
			step, err := h.recover(mail, h.startRecovery(mail), fresh)
			return *mustDone(t, step, err, id)
		},
		"登录后必须改口令": func(t *testing.T, h *harness, id account.UserID) localaccount.Authentication {
			h.dir.setMustChange(id)
			step, err := h.signIn("alice", strongPassword)
			step, err = h.resolve(mustPend(t, step, err, localaccount.ActionChangePassword), localaccount.NewPassword(fresh))
			return *mustDone(t, step, err, id)
		},
		"应用自己拼的": func(_ *testing.T, h *harness, id account.UserID) localaccount.Authentication { return h.proof(id) },
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newSessionHarness(t)
			id := h.user("alice", mail, strongPassword)
			if _, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: signIn(t, h, id)}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// passwordHooks 包一层 PasswordStore: 读出口令之后跑一次 afterLoad, 写之前跑一次 beforeSave。
type passwordHooks struct {
	localaccount.PasswordStore
	afterLoad, beforeSave func()
}

func runOnce(f *func()) {
	if g := *f; g != nil {
		*f = nil
		g()
	}
}

func (p *passwordHooks) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	rec, err := p.PasswordStore.LoadPassword(ctx, id)
	runOnce(&p.afterLoad)
	return rec, err
}

func (p *passwordHooks) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	runOnce(&p.beforeSave)
	return p.PasswordStore.SavePassword(ctx, id, oldHash, rec)
}

// 建会话 (或续期) 与换口令交错、比对时口令还没换: 会话随后被踢掉, 已签出的 access 令牌也要一并失效 (签发时刻早于吊销纪元)。
func TestSessions_建会话与换口令交错时令牌也失效(t *testing.T) {
	const fresh = "the owner's new passphrase"
	ctx := context.Background()
	type hooked struct {
		passwordHooks
		sessions sessionHooks
	}
	setup := func(t *testing.T) (*harness, *hooked, account.UserID, localaccount.Authentication) {
		hooks := &hooked{}
		h, _ := newSessionHarness(t, func(c *localaccount.Config) {
			c.Policy.Sessions.RefreshReuseGrace = 30 * time.Second
			hooks.PasswordStore, c.Passwords = c.Passwords, &hooks.passwordHooks
			hooks.sessions.SessionStore, c.Sessions = c.Sessions, &hooks.sessions
		})
		id := h.user("alice", "alice@example.com", strongPassword)
		step, err := h.signIn("alice", strongPassword)
		return h, hooks, id, *mustDone(t, step, err, id)
	}
	wantDead := func(t *testing.T, h *harness, id account.UserID, tok *localaccount.SessionTokens) {
		t.Helper()
		if tok == nil {
			t.Fatal("这条测试要会话先建成")
		}
		if list, err := h.a.Sessions.List(ctx, id); err != nil || len(list) != 0 {
			t.Errorf("留下了 %d 条会话 (%v)", len(list), err)
		}
		if !localaccount.NewRevocationChecker(h.epochs).IsRevoked(ctx, id, tok.IssuedAt) {
			t.Errorf("旧口令的会话签出的 access 令牌还认得 (iat %s)", tok.IssuedAt)
		}
	}
	t.Run("比对刚读完口令就换了", func(t *testing.T) {
		h, hooks, id, auth := setup(t)
		hooks.afterLoad = func() {
			if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
				t.Error(err)
			}
		}
		tok, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: auth})
		if err != nil {
			t.Fatal(err)
		}
		wantDead(t, h, id, tok)
	})
	t.Run("写新口令时跨过一秒", func(t *testing.T) {
		h, hooks, id, auth := setup(t)
		var tok *localaccount.SessionTokens
		hooks.beforeSave = func() {
			h.clk.advance(time.Second)
			var err error
			if tok, err = h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: auth}); err != nil {
				t.Error(err)
			}
		}
		if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
			t.Fatal(err)
		}
		wantDead(t, h, id, tok)
	})
	t.Run("踢会话时跨过一秒, 还没被踢的正在续期", func(t *testing.T) {
		h, hooks, id, _ := setup(t)
		live := h.start(id)
		var tok *localaccount.SessionTokens
		hooks.sessions.beforeRevoke = func() {
			h.clk.advance(time.Second)
			var err error
			if tok, err = h.refresh(live.RefreshToken); err != nil {
				t.Error(err)
			}
		}
		if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
			t.Fatal(err)
		}
		wantDead(t, h, id, tok)
	})
	t.Run("宽限期内再发的途中", func(t *testing.T) {
		h, hooks, id, _ := setup(t)
		used := h.start(id).RefreshToken
		if _, err := h.refresh(used); err != nil {
			t.Fatal(err)
		}
		hooks.sessions.afterReissue = func() {
			if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
				t.Error(err)
			}
		}
		tok, err := h.refresh(used)
		if err != nil {
			t.Fatal(err)
		}
		wantDead(t, h, id, tok)
	})
	t.Run("重放踢会话时跨过一秒, 还没被踢的正在续期", func(t *testing.T) {
		h, hooks, id, _ := setup(t)
		live, used := h.start(id), h.start(id).RefreshToken
		if _, err := h.refresh(used); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(time.Minute) // 过了宽限期
		var tok *localaccount.SessionTokens
		hooks.sessions.beforeRevoke = func() {
			h.clk.advance(time.Second)
			var err error
			if tok, err = h.refresh(live.RefreshToken); err != nil {
				t.Error(err)
			}
		}
		if _, err := h.refresh(used); err == nil {
			t.Fatal("重放应被拒")
		}
		wantDead(t, h, id, tok)
	})
}

// 核对口令的那几十毫秒里口令换过 (或被去掉): 这次登录不成立, 与口令不对同一个回答。
func TestSignIn_核对期间口令换过(t *testing.T) {
	for name, move := range map[string]func(h *harness, id account.UserID){
		"本人改口令": func(h *harness, id account.UserID) {
			if _, err := h.change(id, strongPassword, "the owner's new passphrase", ""); err != nil {
				h.t.Error(err)
			}
		},
		"管理员立即去掉口令": func(h *harness, id account.UserID) { h.revokeNow(id) },
	} {
		t.Run(name, func(t *testing.T) {
			hooks := &passwordHooks{}
			h := newHarness(t, func(c *localaccount.Config) { hooks.PasswordStore, c.Passwords = c.Passwords, hooks })
			id := h.user("alice", "alice@example.com", strongPassword)
			hooks.afterLoad = func() { move(h, id); h.ev.reset() }
			step, err := h.signIn("alice", strongPassword)
			if err == nil {
				t.Fatalf("凭旧口令登录成功了: %+v", step)
			}
			wantCode(t, err, localaccount.CodeInvalidCredentials)
			h.ev.wantStaleRejected(t, id, "sign_in")
		})
	}
}
