package localaccount_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// elevateFixture 一条会话提升过: old 是提升之前的那一张, raised 是提升之后的, other 是同一个人的另一台设备。
type elevateFixture struct {
	h                  *harness
	cfg                localaccount.Config
	id                 string
	old, raised, other string
	auth               localaccount.Authentication
}

func elevated(t *testing.T, authAge time.Duration, mutate ...func(c *localaccount.Config)) *elevateFixture {
	t.Helper()
	f := &elevateFixture{}
	h, _ := newSessionHarness(t, append(mutate, func(c *localaccount.Config) { f.cfg = *c })...)
	id := h.user("alice", "alice@example.com", strongPassword)
	f.h, f.id, f.other, f.old = h, string(id), h.start(id).RefreshToken, h.start(id).RefreshToken
	h.clk.advance(20 * time.Minute)
	f.auth = h.proof(id)
	h.clk.advance(authAge)
	tok, err := h.a.Sessions.Elevate(context.Background(), localaccount.SessionElevate{RefreshToken: f.old, Auth: f.auth})
	if err != nil {
		t.Fatal(err)
	}
	f.raised = tok.RefreshToken
	return f
}

// 提升会话要换令牌, 正是为了让之前被偷的那一张用不了: 宽限期内拿它来续期, 拿不到提升之后的会话。只拒绝, 不踢人 (多半是同时
// 续期的另一个标签页); 过了宽限期照旧是重放。认证结果是几分钟之前的也一样, 宽限从换令牌的那一刻算。
func TestRefreshReuse_提升之前的令牌续不了期(t *testing.T) {
	for _, authAge := range []time.Duration{0, 5 * time.Minute} {
		f := elevated(t, authAge, withReuseGrace)
		h := f.h
		for range 3 {
			h.clk.advance(2 * time.Second)
			if tok, err := h.refresh(f.old); !errors.Is(err, localaccount.CodeInvalidCredentials) {
				t.Fatalf("认证之后 %v 才提升: 提升之前的令牌续到了期: %+v, %v", authAge, tok, err)
			}
		}
		if h.ev.has(audit.SessionReplayDetected) {
			t.Fatalf("认证之后 %v 才提升: 宽限期内当成了重放", authAge)
		}
		// 同一个认证结果再来提升照旧交回同一张
		again, err := h.a.Sessions.Elevate(context.Background(), localaccount.SessionElevate{RefreshToken: f.old, Auth: f.auth})
		if err != nil || again.RefreshToken != f.raised {
			t.Fatalf("认证之后 %v 才提升, 没收到响应再来: %v", authAge, err)
		}
		h.clk.advance(reuseGrace)
		if _, err := h.refresh(f.old); !errors.Is(err, localaccount.CodeInvalidCredentials) || !h.ev.has(audit.SessionReplayDetected) {
			t.Fatalf("过了宽限期应按重放处置: %v", err)
		}
		if _, err := h.refresh(f.raised); err == nil {
			t.Error("重放之后会话还在")
		}
	}
}

// 提升之后没有别的事: 提升过的会话与别的设备照常续期。
func TestRefreshReuse_拒绝提升之前的令牌不影响别人(t *testing.T) {
	f := elevated(t, 0, withReuseGrace)
	_, _ = f.h.refresh(f.old)
	for name, token := range map[string]string{"提升过的会话": f.raised, "另一台设备": f.other} {
		if _, err := f.h.refresh(token); err != nil {
			t.Errorf("%s 掉线了: %v", name, err)
		}
	}
}

// 提升之后换了密钥: 旧密钥在 Previous 里时照样认得出「是提升换掉的」, 只拒绝。
func TestRefreshReuse_提升之后换密钥(t *testing.T) {
	f := elevated(t, 0, withReuseGrace)
	f.cfg.Keys.RefreshTokens = localaccount.KeySet{Current: bytes.Repeat([]byte{12}, 32), Previous: [][]byte{f.cfg.Keys.RefreshTokens.Current}}
	rotated, err := localaccount.NewAccounts(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Sessions.Refresh(context.Background(), localaccount.SessionRefresh{RefreshToken: f.old}); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatal(err)
	}
	if f.h.ev.has(audit.SessionReplayDetected) {
		t.Error("当成了重放")
	}
}

// 没开宽限: 提升之前的那一张再来照旧是重放。
func TestElevate_没开宽限时旧令牌是重放(t *testing.T) {
	f := elevated(t, 0)
	if _, err := f.h.refresh(f.old); !errors.Is(err, localaccount.CodeInvalidCredentials) || !f.h.ev.has(audit.SessionReplayDetected) {
		t.Fatalf("应按重放处置: %v", err)
	}
}

// 宽限期内拿刚换掉的那一张来, 交回当前的之前照样核对会话还能不能用。
func TestRefreshReuse_宽限期内照样核对(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(c *localaccount.Config)
		break_ func(h *harness, id string)
	}{
		"账号刚停用": {nil, func(h *harness, id string) { h.dir.setEnabled(accountID(id), false) }},
		"超过闲置上限": {func(c *localaccount.Config) { c.Policy.Sessions.IdleTimeout = 10 * time.Second },
			func(h *harness, _ string) { h.clk.advance(11 * time.Second) }},
		"超过总时长": {func(c *localaccount.Config) {
			c.Policy.Sessions.RefreshTTL, c.Policy.Sessions.MaxLifetime = 15*time.Second, 20*time.Second
			c.Sessions = overdueSessions{c.Sessions}
		}, func(h *harness, _ string) { h.clk.advance(11 * time.Second) }},
		"刚登出所有人 (会话行还没吊销到)": {nil, func(h *harness, _ string) {
			h.clk.advance(time.Second)
			if err := h.epochs.AdvanceEpoch(context.Background(), "", h.clk.now()); err != nil {
				h.t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			mutate := []func(*localaccount.Config){withReuseGrace}
			if c.mutate != nil {
				mutate = append(mutate, c.mutate)
			}
			h, iss := newSessionHarness(t, mutate...)
			id := h.user("alice", "alice@example.com", strongPassword)
			old := h.start(id).RefreshToken
			h.clk.advance(9 * time.Second)
			current, err := h.refresh(old)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := h.refresh(old); err != nil || again.RefreshToken != current.RefreshToken {
				t.Fatalf("对照: 宽限期内应交回同一张: %+v, %v", again, err)
			}
			if list, err := h.a.Sessions.List(context.Background(), id); err != nil || len(list) != 1 || !list[0].ExpiresAt.Equal(current.Session.ExpiresAt) {
				t.Fatalf("宽限期内再来不该动会话的过期时刻: %+v, %v", list, err)
			}
			c.break_(h, string(id))
			signed := iss.count()
			if _, err := h.refresh(old); !errors.Is(err, localaccount.CodeInvalidCredentials) {
				t.Errorf("应拒绝: %v", err)
			}
			if iss.count() != signed {
				t.Error("拒绝之前签出了 access 令牌")
			}
			if h.ev.has(audit.SessionReplayDetected) {
				t.Error("当成了重放")
			}
		})
	}
}

// overdueSessions 存的过期时刻比门面给的晚 (存储没照着存): 总时长要由门面自己核对。
type overdueSessions struct{ localaccount.SessionStore }

func (s overdueSessions) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	rec.ExpiresAt = rec.ExpiresAt.Add(time.Hour)
	return s.SessionStore.CreateSession(ctx, rec, refresh)
}

func (s overdueSessions) RotateSession(ctx context.Context, old, next localaccount.RefreshHashes, exp, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	return s.SessionStore.RotateSession(ctx, old, next, exp.Add(time.Hour), at, d)
}
