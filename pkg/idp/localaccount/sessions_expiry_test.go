package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// frozenRotate 查的时候按真实时钟看过期, 轮换时不看 (内层 memstore 的时钟停在建会话那一刻): 契约现在判它为红,
// 门面也不能让它把过期的 refresh 救活。
type frozenRotate struct {
	*memstore.Sessions
	now func() time.Time
}

func (s *frozenRotate) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	rec, ok, err := s.Sessions.FindSessionByHash(ctx, hash)
	if ok && !s.now().Before(rec.ExpiresAt) {
		return localaccount.SessionRecord{}, false, nil
	}
	return rec, ok, err
}

// expiredFinder 查的时候也交出过期的会话 (契约不许): 门面自己核对过期时刻。
type expiredFinder struct{ *memstore.Sessions }

func (s expiredFinder) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	return s.Sessions.FindSessionByHash(ctx, hash)
}

func sessionHarness(t *testing.T, store localaccount.SessionStore) *harness {
	return newHarness(t, func(c *localaccount.Config) {
		c.Revoker = nil
		c.Sessions = store
		c.IssueAccess = func(_ context.Context, s localaccount.SessionInfo, at time.Time) (string, time.Time, error) {
			return "access-for-" + s.SessionID, at.Add(time.Hour), nil
		}
	})
}

// 预查不到、轮换却换到了 (存储前后不一致): 不签发, 吊销这一条 —— 过期的 refresh 不会因为轮换的条件漏了过期而复活。
func TestSessions_预查不到却换到了不签发(t *testing.T) {
	frozen := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	store := &frozenRotate{Sessions: memstore.NewSessions(memstore.WithClock(func() time.Time { return frozen }))}
	h := sessionHarness(t, store)
	store.now = h.clk.now
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	toks, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id)})
	if err != nil {
		t.Fatal(err)
	}
	h.clk.advance(31 * 24 * time.Hour) // 30 天滚动有效期已过, 90 天总时长还没到
	if _, err := h.a.Sessions.Refresh(ctx, localaccount.SessionRefresh{RefreshToken: toks.RefreshToken}); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
		t.Fatalf("已过期的 refresh 续期应被拒, 得到 %v", err)
	}
	ev, ok := h.ev.find(audit.SessionRefreshRejected)
	if !ok || ev.Reason != "inconsistent_store" {
		t.Fatalf("应发 session.refresh_rejected (inconsistent_store): %+v", ev)
	}
	if list, _ := store.Sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Fatalf("换上的那一条应被吊销, 还剩 %d 条", len(list))
	}
}

// 存储交出了过期的会话: 门面按记录里的过期时刻拒绝。
func TestSessions_门面自己核对过期时刻(t *testing.T) {
	frozen := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	h := sessionHarness(t, expiredFinder{memstore.NewSessions(memstore.WithClock(func() time.Time { return frozen }))})
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	toks, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id)})
	if err != nil {
		t.Fatal(err)
	}
	h.clk.advance(31 * 24 * time.Hour)
	if _, err := h.a.Sessions.Refresh(ctx, localaccount.SessionRefresh{RefreshToken: toks.RefreshToken}); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
		t.Fatalf("已过期的 refresh 续期应被拒, 得到 %v", err)
	}
	if ev, ok := h.ev.find(audit.SessionRefreshRejected); !ok || ev.Reason != "expired" {
		t.Fatalf("应发 session.refresh_rejected (expired): %+v", ev)
	}
}

// 注销时库管的会话物理删除 (行里有设备描述与来源地址), 不只是吊销。
func TestDeletion_库管的会话物理删除(t *testing.T) {
	store := memstore.NewSessions()
	h := sessionHarness(t, store)
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	for range 2 {
		if _, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id), Device: localaccount.Device{Description: "browser", Source: "203.0.113.9"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.a.Deletion.Delete(ctx, h.proof(id), localaccount.DeleteHooks{}); err != nil {
		t.Fatal(err)
	}
	if n, err := store.DeleteUserSessions(ctx, id); err != nil || n != 0 {
		t.Fatalf("注销之后还留着 %d 行会话 (%v)", n, err)
	}
}

// 踢一台设备: 交了别人的会话编号 (或已经失效的) 什么都不做, 也不记成「吊销了 1 条」。
func TestSessions_踢设备只在真的吊销了时记事件(t *testing.T) {
	h := sessionHarness(t, memstore.NewSessions())
	alice := h.user("alice", "alice@example.com", strongPassword)
	bob := h.user("bob", "bob@example.com", strongPassword)
	ctx := context.Background()
	toks, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(alice)})
	if err != nil {
		t.Fatal(err)
	}
	h.ev.reset()
	if err := h.a.Sessions.Revoke(ctx, bob, toks.Session.ID); err != nil || h.ev.has(audit.SessionRevoked) {
		t.Fatalf("别人的会话编号: %v, 事件 %v", err, h.ev.kinds())
	}
	if err := h.a.Sessions.Revoke(ctx, alice, toks.Session.ID); err != nil || !h.ev.has(audit.SessionRevoked) {
		t.Fatalf("自己的会话: %v, 事件 %v", err, h.ev.kinds())
	}
	h.ev.reset()
	if err := h.a.Sessions.Revoke(ctx, alice, toks.Session.ID); err != nil || h.ev.has(audit.SessionRevoked) {
		t.Fatalf("已经吊销的: %v, 事件 %v", err, h.ev.kinds())
	}
}
