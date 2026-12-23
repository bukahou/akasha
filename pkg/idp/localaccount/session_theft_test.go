package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 续期令牌被偷: 对方先续了几次之后本人才来, 隔多少次都要认得出是重放, 把两边都踢出去。
func TestSessions_对方先续几次也认得出重放(t *testing.T) {
	for _, n := range []int{1, 2, 3, 10} {
		h, _ := newSessionHarness(t)
		id := h.user("alice", "alice@example.com", strongPassword)
		owner := h.start(id).RefreshToken
		stolen := owner
		for range n {
			h.clk.advance(time.Minute)
			next, err := h.refresh(stolen)
			if err != nil {
				t.Fatal(err)
			}
			stolen = next.RefreshToken
		}
		h.ev.reset()
		if _, err := h.refresh(owner); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
			t.Fatalf("对方先续 %d 次, 本人再来: %v", n, err)
		}
		if ev, ok := h.ev.find(audit.SessionReplayDetected); !ok || ev.UserID != id || ev.Count != 1 {
			t.Errorf("对方先续 %d 次: 重放事件 %+v (%v)", n, ev, ok)
		}
		if _, err := h.refresh(stolen); err == nil {
			t.Errorf("对方先续 %d 次: 认出之后对方的会话还能续", n)
		}
	}
}

// 处置过的重放不再处置第二遍: 那条会话已经吊销, 同一张旧令牌再来只拒绝它自己, 本人之后登录的会话不受影响。
func TestSessions_处置过的旧令牌不再踢人(t *testing.T) {
	ctx := context.Background()
	for name, settle := range map[string]func(h *harness, old, current string) error{
		"重放处置过": func(h *harness, old, _ string) error { _, err := h.refresh(old); _ = err; return nil },
		"本人登出过": func(h *harness, _, current string) error { return h.a.Sessions.End(ctx, current) },
		"管理员踢过": func(h *harness, _, _ string) error {
			_, err := h.a.Admin.RevokeSessions(ctx, "u-1", "banned")
			return err
		},
		"过期了": func(h *harness, _, _ string) error { h.clk.advance(31 * 24 * time.Hour); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newSessionHarness(t)
			id := h.user("alice", "alice@example.com", strongPassword)
			old := h.start(id).RefreshToken
			h.clk.advance(time.Minute)
			next, err := h.refresh(old)
			if err != nil {
				t.Fatal(err)
			}
			if err := settle(h, old, next.RefreshToken); err != nil {
				t.Fatal(err)
			}
			h.clk.advance(time.Minute)
			fresh := h.start(id).RefreshToken
			for range 3 {
				h.ev.reset()
				h.clk.advance(time.Minute)
				if _, err := h.refresh(old); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
					t.Fatalf("旧令牌: %v", err)
				}
				if h.ev.has(audit.SessionReplayDetected) {
					t.Error("那条会话早已失效, 旧令牌又被当成重放")
				}
				tok, err := h.refresh(fresh)
				if err != nil {
					t.Fatalf("本人重新登录之后的会话被旧令牌踢掉了: %v", err)
				}
				fresh = tok.RefreshToken
			}
		})
	}
}

// 随便填的、改过的令牌不查库、不报存储故障, 也不把其中任何一段写进事件。
func TestSessions_不像令牌的不查库(t *testing.T) {
	store := &countingSessions{}
	h, _ := newSessionHarness(t, func(c *localaccount.Config) { store.SessionStore, c.Sessions = c.Sessions, store })
	id := h.user("alice", "alice@example.com", strongPassword)
	good := h.start(id).RefreshToken
	ctx := context.Background()
	store.calls = 0
	for _, bad := range []string{"", "nope", good[:len(good)-1], good + "x", good[:43] + "!" + good[44:], good[:50] + "\n" + good[51:]} {
		h.ev.reset()
		_, err := h.refresh(bad)
		wantCode(t, err, localaccount.CodeInvalidCredentials)
		ev, ok := h.ev.find(audit.SessionRefreshRejected)
		if ok != (bad != "") || ok && (ev.Reason != "malformed" || ev.UserID != "" || ev.Detail != "") {
			t.Errorf("续期的事件 %+v (%v)", ev, ok)
		}
		_, err = h.a.Sessions.Elevate(ctx, localaccount.SessionElevate{RefreshToken: bad, Auth: h.proof(id)})
		wantCode(t, err, localaccount.CodeInvalidCredentials)
		if err := h.a.Sessions.End(ctx, bad); err != nil {
			t.Errorf("登出: %v", err)
		}
	}
	if store.calls != 0 {
		t.Errorf("不像令牌的值查了 %d 次库", store.calls)
	}
	if _, err := h.refresh(good); err != nil {
		t.Errorf("好的那一张: %v", err)
	}
}

// countingSessions 数按哈希查与轮换的次数。
type countingSessions struct {
	localaccount.SessionStore
	calls int
}

func (s *countingSessions) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	s.calls++
	return s.SessionStore.FindSessionByHash(ctx, hash)
}

func (s *countingSessions) RotateSession(ctx context.Context, old, next localaccount.RefreshHashes, exp, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	s.calls++
	return s.SessionStore.RotateSession(ctx, old, next, exp, at, d)
}

func (s *countingSessions) RevokeSessionByHash(ctx context.Context, hash []byte) error {
	s.calls++
	return s.SessionStore.RevokeSessionByHash(ctx, hash)
}

// 宽限期只给刚换掉的那一张, 而且只在它的下一张还没被用过时; 更早用过的在宽限期内再来也是重放。
func TestSessions_宽限期只宽限刚换掉的(t *testing.T) {
	setup := func(t *testing.T) (*harness, string, string) {
		h, _ := newSessionHarness(t, func(c *localaccount.Config) { c.Policy.Sessions.RefreshReuseGrace = 30 * time.Second })
		first := h.start(h.user("alice", "alice@example.com", strongPassword)).RefreshToken
		h.clk.advance(time.Second)
		second, err := h.refresh(first)
		if err != nil {
			t.Fatal(err)
		}
		h.clk.advance(time.Second)
		return h, first, second.RefreshToken
	}
	t.Run("更早用过的", func(t *testing.T) {
		h, first, second := setup(t)
		if _, err := h.refresh(second); err != nil {
			t.Fatal(err)
		}
		if _, err := h.refresh(first); err == nil || !h.ev.has(audit.SessionReplayDetected) || h.ev.has(audit.SessionReuseGrace) {
			t.Fatalf("隔了一次的旧令牌在宽限期内: %v", err)
		}
	})
	t.Run("偷到旧令牌的在宽限期内来: 拿到同一张, 一方续过、另一方再来就认出重放", func(t *testing.T) {
		h, first, second := setup(t)
		again, err := h.refresh(first)
		if err != nil || !h.ev.has(audit.SessionReuseGrace) {
			t.Fatalf("刚换掉的那一张应宽限: %v", err)
		}
		if again.RefreshToken != second {
			t.Fatal("交回了另一张: 两边各续各的, 一方掉线, 或再也认不出分叉")
		}
		third, err := h.refresh(second)
		if err != nil {
			t.Fatal(err)
		}
		h.clk.advance(time.Minute)
		if _, err := h.refresh(again.RefreshToken); err == nil || !h.ev.has(audit.SessionReplayDetected) {
			t.Fatalf("另一方过了宽限期再来: %v", err)
		}
		if _, err := h.refresh(third.RefreshToken); err == nil {
			t.Fatal("认出重放之后另一方还能续")
		}
	})
}

// 从 gokit 换过来的令牌续一次就换成新格式, 之后隔多少次都认得出重放。
func TestSessions_旧格式续一次之后认得出重放(t *testing.T) {
	var store localaccount.SessionStore
	h, _ := newSessionHarness(t, func(c *localaccount.Config) { store = c.Sessions })
	id := h.user("alice", "alice@example.com", strongPassword)
	f, now := loadGokitFixture(t), h.clk.now()
	if _, err := store.CreateSession(context.Background(), localaccount.SessionRecord{UserID: id, CreatedAt: now, LastActiveAt: now,
		ExpiresAt: now.Add(time.Hour)}, localaccount.RefreshHashes{Token: unhex(t, f.Refresh.SHA256Hex)}); err != nil {
		t.Fatal(err)
	}
	first, err := h.refresh(f.Refresh.Token)
	if err != nil {
		t.Fatal(err)
	}
	stolen := first.RefreshToken
	for range 3 {
		h.clk.advance(time.Minute)
		next, err := h.refresh(stolen)
		if err != nil {
			t.Fatal(err)
		}
		stolen = next.RefreshToken
	}
	if _, err := h.refresh(first.RefreshToken); err == nil || !h.ev.has(audit.SessionReplayDetected) {
		t.Fatalf("换成新格式的那一张被偷去续了 3 次: %v", err)
	}
}
