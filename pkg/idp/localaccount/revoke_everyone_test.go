package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 登出所有人之后纪元丢了 (Redis 重启没持久化、按内存淘汰): 之前的会话照样续不了 —— 会话行自己也吊销了。
func TestRevokeEveryone_纪元丢了之前的会话也续不了(t *testing.T) {
	ctx := context.Background()
	h, _ := newSessionHarness(t)
	alice, bob := h.user("alice", "alice@example.com", strongPassword), h.user("bob", "bob@example.com", strongPassword)
	a, b := h.start(alice), h.start(bob)
	h.clk.advance(time.Minute)
	out, err := h.a.Admin.RevokeEveryone(localaccount.WithActor(ctx, "admin"), "key leaked")
	if err != nil || !out.EpochAdvanced || out.Sessions != 2 {
		t.Fatalf("登出所有人: %+v (%v), 期望纪元已推进、吊销 2 条", out, err)
	}
	if ev, ok := h.ev.find(audit.SessionsRevokedEveryone); !ok || ev.Count != 2 || ev.Reason != "key leaked" || ev.Actor != "admin" {
		t.Errorf("事件 %+v (%v)", ev, ok)
	}
	if _, err := h.epochs.PurgeEpochs(ctx, h.clk.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.ev.reset()
	for name, tok := range map[string]*localaccount.SessionTokens{"alice": a, "bob": b} {
		if _, err := h.refresh(tok.RefreshToken); err == nil {
			t.Errorf("%s: 纪元丢了之后又续上了", name)
		}
	}
	if h.ev.has(audit.SessionReplayDetected) {
		t.Error("被登出的会话再来续期当成了重放")
	}
	if _, err := h.refresh(h.start(alice).RefreshToken); err != nil {
		t.Errorf("之后重新登录的会话: %v", err)
	}
}

// brokenEveryone 吊销会话行做到一半出错的会话存储。
type brokenEveryone struct {
	localaccount.SessionStore
	err error
}

func (s *brokenEveryone) RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error) {
	if s.err != nil {
		return 7, s.err
	}
	return s.SessionStore.RevokeSessionsCreatedBefore(ctx, before)
}

// 会话行没吊销完: 报错, 说清纪元已经生效、吊销了几条; 重跑接着做完。纪元没推成时一条会话都不动。
func TestRevokeEveryone_中途出错(t *testing.T) {
	ctx := context.Background()
	store := &brokenEveryone{err: errStoreDown}
	h, _ := newSessionHarness(t, func(c *localaccount.Config) { store.SessionStore, c.Sessions = c.Sessions, store })
	tok := h.start(h.user("alice", "alice@example.com", strongPassword))
	h.clk.advance(time.Minute)
	out, err := h.a.Admin.RevokeEveryone(ctx, "key leaked")
	wantCode(t, err, localaccount.CodeLookupUnavailable)
	if !errors.Is(err, errStoreDown) || !strings.Contains(err.Error(), "纪元") || !out.EpochAdvanced || out.Sessions != 7 {
		t.Fatalf("得到 %+v (%v)", out, err)
	}
	if ev, ok := h.ev.find(audit.SessionsRevokedEveryone); !ok || ev.Count != 7 || ev.Detail == "" {
		t.Errorf("做到一半也要留事件 (纪元已经生效): %+v (%v)", ev, ok)
	}
	if !h.a.RevocationChecker().IsRevoked(ctx, tok.Session.UserID, tok.IssuedAt) {
		t.Error("报错时纪元应已生效")
	}
	store.err = nil
	if out, err := h.a.Admin.RevokeEveryone(ctx, "key leaked"); err != nil || out.Sessions != 1 {
		t.Fatalf("重跑: %+v (%v)", out, err)
	}

	broken, _ := newSessionHarness(t, func(c *localaccount.Config) { c.Epochs = brokenEpochs{} })
	alive := broken.start(broken.user("bob", "bob@example.com", strongPassword))
	if out, err := broken.a.Admin.RevokeEveryone(ctx, "key leaked"); err == nil || out != (localaccount.EveryoneRevoked{}) {
		t.Fatalf("纪元推不动: %+v (%v)", out, err)
	}
	if list, _ := broken.a.Sessions.List(ctx, alive.Session.UserID); len(list) != 1 {
		t.Error("纪元没推成却动了会话")
	}
}

// 自己管会话的应用: 登出所有人同样经它的 Revoker 吊销。
func TestRevokeEveryone_自己管会话的应用(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	h.session(id, "s1")
	if out, err := h.a.Admin.RevokeEveryone(ctx, "key leaked"); err != nil || out.Sessions != 1 {
		t.Fatalf("登出所有人: %+v (%v)", out, err)
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Errorf("应用的会话还剩 %d 条", len(list))
	}
}
