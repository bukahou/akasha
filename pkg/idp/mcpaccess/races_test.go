package mcpaccess_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// slowInstance 换令牌落在另一个实例上: 它的钟慢两秒, 而且看过「允许还在」之后、写库之前停了一下 (between 在这时跑)。
type slowInstance struct {
	store.MCPRecords
	between func()
}

func (s *slowInstance) pause(now time.Time) time.Time {
	if s.between != nil {
		s.between()
	}
	return now.Add(-2 * time.Second)
}

func (s *slowInstance) ExchangeCodeWithAccess(ctx context.Context, hash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	return s.MCPRecords.ExchangeCodeWithAccess(ctx, hash, s.pause(now), next, access)
}

func (s *slowInstance) RotateRefreshWithAccess(ctx context.Context, hash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	return s.MCPRecords.RotateRefreshWithAccess(ctx, hash, s.pause(now), next, access)
}

// 断开夹在换令牌的中间, 而换令牌的那个实例钟慢: 断开返回之后也不许签出新的。
func TestDisconnect_夹在钟慢的实例换令牌中间(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(w *world, refresh string) error{
		"断开":   func(w *world, _ string) error { return w.m.Disconnect(ctx, "alice", programURL) },
		"断开全部": func(w *world, _ string) error { return w.m.DisconnectAll(ctx, "alice") },
		"程序自己撤销": func(w *world, refresh string) error {
			w.post("/connect/revoke", url.Values{"client_id": {programURL}, "token": {refresh}})
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			var slow *slowInstance
			w := newWorld(t, func(cfg *mcpaccess.Config) { slow = &slowInstance{MCPRecords: cfg.Records}; cfg.Records = slow })
			ts := w.connect("alice", programURL, webCallback)
			slow.between = func() {
				slow.between = nil
				if err := end(w, ts.RefreshToken); err != nil {
					t.Error(err)
				}
			}
			if status, got := w.refresh(programURL, ts.RefreshToken); status == http.StatusOK {
				t.Errorf("续期签出了新的一组")
				w.mustReject(got.AccessToken, mcpaccess.ErrInvalidToken, "断开之后签出的")
			}
			if name == "程序自己撤销" {
				return // 它撤销的是已经兑换过的那一组
			}
			p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
			target, err := redirectOf(w.m.Allow(ctx, p.Ticket, "alice"))
			if err != nil {
				t.Fatal(err)
			}
			slow.between = func() {
				slow.between = nil
				if err := end(w, ""); err != nil {
					t.Error(err)
				}
			}
			if status, got := w.post("/connect/token", codeForm(programURL, webCallback, w.callbackParams(target, webCallback).Get("code"))); status == http.StatusOK {
				t.Errorf("兑换签出了新的一组")
				w.mustReject(got.AccessToken, mcpaccess.ErrInvalidToken, "断开之后签出的")
			}
		})
	}
}

// 有的程序用 golang.org/x/oauth2 续期 (官方 Go 开发包的客户端默认就是), 它不带 resource。这里只有一个资源: 没带就是它。
func TestRefresh_没带resource(t *testing.T) {
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	srv := httptest.NewServer(w.mux)
	defer srv.Close()
	cfg := &oauth2.Config{ClientID: programURL, Endpoint: oauth2.Endpoint{TokenURL: srv.URL + "/connect/token", AuthStyle: oauth2.AuthStyleInParams}}
	renewed, err := cfg.TokenSource(t.Context(), &oauth2.Token{RefreshToken: ts.RefreshToken, Expiry: time.Now().Add(-time.Hour)}).Token()
	if err != nil {
		t.Fatalf("续期: %v", err)
	}
	w.mustCaller(renewed.AccessToken)
	form := refreshForm(programURL, renewed.RefreshToken)
	form.Set("resource", "https://other.example.test/mcp")
	if status, got := w.post("/connect/token", form); status != http.StatusBadRequest || got.Error != "invalid_target" {
		t.Errorf("带了别的资源: %d %q", status, got.Error)
	}
}

// 应用后来不分权限了: 只允许过「读」的旧令牌不能变成「全部」。
func TestAuthenticate_权限的登记整个拿掉(t *testing.T) {
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	later := w.sharing(func(cfg *mcpaccess.Config) { cfg.Server.Scopes, cfg.Server.InitialScopes = nil, nil })
	later.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "权限都不在登记里了")
	// 本来就不分权限的照常
	plain := newWorld(t, func(cfg *mcpaccess.Config) { cfg.Server.Scopes, cfg.Server.InitialScopes = nil, nil })
	if caller := plain.mustCaller(plain.connect("alice", programURL, webCallback, "scope", "").AccessToken); len(caller.Scopes) != 0 {
		t.Errorf("不分权限的: %v", caller.Scopes)
	}
}

// 用户点了断开 (或改完口令) 立刻关掉页面, 请求的 ctx 取消了: 照样断干净。
func TestDisconnect_请求取消了也做完(t *testing.T) {
	for name, end := range map[string]func(ctx context.Context, m *mcpaccess.MCPAccess) error{
		"断开":   func(ctx context.Context, m *mcpaccess.MCPAccess) error { return m.Disconnect(ctx, "alice", programURL) },
		"断开全部": func(ctx context.Context, m *mcpaccess.MCPAccess) error { return m.DisconnectAll(ctx, "alice") },
		"注销":   func(ctx context.Context, m *mcpaccess.MCPAccess) error { return m.EraseUser(ctx, "alice") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, func(cfg *mcpaccess.Config) { cfg.Records = cancelAware{cfg.Records} })
			ts := w.connect("alice", programURL, webCallback)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := end(ctx, w.m); err != nil {
				t.Errorf("没有做完: %v", err)
			}
			w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, name)
		})
	}
}

// cancelAware 像真的数据库一样: ctx 取消了就不做。
type cancelAware struct{ store.MCPRecords }

func (c cancelAware) ListActive(ctx context.Context, u account.UserID) ([]consent.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.MCPRecords.ListActive(ctx, u)
}

func (c cancelAware) ExpireGrant(ctx context.Context, u account.UserID, client, resource string, now time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return c.MCPRecords.ExpireGrant(ctx, u, client, resource, now)
}

func (c cancelAware) EraseUser(ctx context.Context, u account.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.MCPRecords.EraseUser(ctx, u)
}
