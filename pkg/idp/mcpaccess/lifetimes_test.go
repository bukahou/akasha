package mcpaccess_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

type noParking struct{ store.MCPRecords }

func (noParking) ParkRequest(context.Context, *store.ParkedRequest) error { return errNoParking }

// agedRecords 让允许的记录与签发的时刻看起来早了 consentAge、issuedAge (相当于过了这么久)。
type agedRecords struct {
	store.MCPRecords
	consentAge, issuedAge time.Duration
}

func (a agedRecords) aged(recs []consent.Record, err error) ([]consent.Record, error) {
	recs = slices.Clone(recs)
	for i := range recs {
		recs[i].CreatedAt = recs[i].CreatedAt.Add(-a.consentAge)
	}
	return recs, err
}

func (a agedRecords) ActiveFor(ctx context.Context, u account.UserID, c, r string) ([]consent.Record, error) {
	return a.aged(a.MCPRecords.ActiveFor(ctx, u, c, r))
}

func (a agedRecords) ListActive(ctx context.Context, u account.UserID) ([]consent.Record, error) {
	return a.aged(a.MCPRecords.ListActive(ctx, u))
}

func (a agedRecords) LastIssuedAt(ctx context.Context, u account.UserID, resource string) (map[string]time.Time, error) {
	last, err := a.MCPRecords.LastIssuedAt(ctx, u, resource)
	for k, at := range last {
		last[k] = at.Add(-a.issuedAge)
	}
	return last, err
}

// 点一次允许管多久: 一直在用的最长 90 天, 30 天没用的失效。失效之后要重新问, 手里的不再续, 也不列出来。
func TestLifetimes_点一次允许管多久(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		consentAge, issuedAge time.Duration
		alive                 bool
	}{
		{0, 0, true}, {29 * day, 29 * day, true}, {31 * day, 31 * day, false}, {80 * day, 29 * day, true}, {80 * day, 31 * day, false},
		{89 * day, 0, true}, {91 * day, 0, false},
	} {
		t.Run(fmt.Sprintf("%d天前允许_%d天前用过", c.consentAge/day, c.issuedAge/day), func(t *testing.T) {
			w := newWorld(t)
			ts := w.connect("alice", programURL, webCallback)
			later := w.sharing(func(cfg *mcpaccess.Config) { cfg.Records = agedRecords{w.records, c.consentAge, c.issuedAge} })
			if list, err := later.m.Connections(context.Background(), "alice"); err != nil || (len(list) == 1) != c.alive {
				t.Errorf("列出 %d 个 (%v)", len(list), err)
			}
			if asked := later.continueAs(later.parkedHandle(authorizeQuery(programURL, webCallback)), "alice").Prompt != nil; asked == c.alive {
				t.Errorf("再来连接时问了 %v", asked)
			}
			if status, _ := later.refresh(programURL, ts.RefreshToken); (status == http.StatusOK) != c.alive {
				t.Errorf("续期: %d", status)
			}
		})
	}
}

func TestDisconnectAll(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.connect("alice", programURL, webCallback), w.connect("alice", desktopURL, "http://localhost:1/callback")
	again, other := w.connect("alice", desktopURL, "http://localhost:2/callback"), w.connect("bob", programURL, webCallback)
	if err := w.m.DisconnectAll(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	for i, ts := range []tokenResponse{a, b, again} {
		w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, fmt.Sprintf("第 %d 个", i))
	}
	w.mustCaller(other.AccessToken)
	revoked := 0
	for _, k := range w.kinds() {
		if k == audit.ConsentRevoked {
			revoked++
		}
	}
	if revoked != 2 {
		t.Errorf("每个程序一个事件: %d", revoked)
	}
	if err := w.m.DisconnectAll(ctx, "alice"); err != nil {
		t.Errorf("再调一次: %v", err)
	}
	// 断开之后重新连接, 要重新点允许
	if p := w.prompt(authorizeQuery(programURL, webCallback), "alice"); p.Ticket == "" {
		t.Error("应重新问")
	}
	for _, call := range []func() error{
		func() error { return w.m.DisconnectAll(ctx, "") }, func() error { return w.m.EraseUser(ctx, "") },
		func() error { return w.m.Disconnect(ctx, "", programURL) },
		func() error { _, err := w.m.Connections(ctx, ""); return err },
	} {
		if call() == nil {
			t.Error("空的用户编号应拒绝")
		}
	}
}

// 断开夹在「点了允许」与「程序来换令牌」之间: 换不出来。
func TestDisconnect_还没换令牌(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	target, err := redirectOf(w.m.Allow(ctx, p.Ticket, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := w.m.Connections(ctx, "alice"); len(list) != 1 || !list[0].LastUsedAt.IsZero() {
		t.Errorf("还没来取令牌: %+v", list)
	}
	if err := w.m.Disconnect(ctx, "alice", programURL); err != nil {
		t.Fatal(err)
	}
	if status, ts := w.post("/connect/token", codeForm(programURL, webCallback, w.callbackParams(target, webCallback).Get("code"))); status != http.StatusBadRequest || ts.Error != "invalid_grant" {
		t.Errorf("断开之后兑换: %d %q", status, ts.Error)
	}
}

// 几个会话同时续期、同时断开: 断开返回之后, 没有一张还能用。
func TestDisconnect_与续期同时(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		w := newWorld(t)
		first := w.connect("alice", programURL, webCallback)
		tokens := make([]string, 4)
		var wg sync.WaitGroup
		for i := range tokens {
			wg.Go(func() {
				if status, ts := w.refresh(programURL, first.RefreshToken); status == http.StatusOK {
					tokens[i] = ts.AccessToken
				}
			})
		}
		wg.Go(func() {
			if err := w.m.Disconnect(ctx, "alice", programURL); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		for _, token := range append(tokens, first.AccessToken) {
			if token != "" {
				w.mustReject(token, mcpaccess.ErrInvalidToken, "断开之后")
			}
		}
	}
}

func TestRun_清理过期的(t *testing.T) {
	w := newWorld(t)
	old := &store.ParkedRequest{HandleHash: op.HashOpaque("old"), Request: "/connect/authorize?x", ExpiresAt: time.Now().Add(-2 * time.Hour)}
	if err := w.records.ParkRequest(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.m.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := w.records.FindParkedRequest(ctx, old.HandleHash)
		if err == nil && r == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("没有清理: %+v (%v)", r, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消之后 Run 没有返回")
	}
	// 过期的句柄不认 (还没清理的也一样)
	h := w.parkedHandle(authorizeQuery(programURL, webCallback))
	expired := w.sharing(func(c *mcpaccess.Config) { c.Records = expiredParking{w.records} })
	if _, err := expired.m.ContinueRequest(context.Background(), h, "alice"); !errors.Is(err, mcpaccess.ErrInvalidHandle) {
		t.Errorf("过期的句柄: %v", err)
	}
}

type expiredParking struct{ store.MCPRecords }

func (e expiredParking) FindParkedRequest(ctx context.Context, hash string) (*store.ParkedRequest, error) {
	r, err := e.MCPRecords.FindParkedRequest(ctx, hash)
	if r != nil {
		r.ExpiresAt = time.Now()
	}
	return r, err
}
