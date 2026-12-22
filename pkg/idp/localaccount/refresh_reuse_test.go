package localaccount_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// 两个请求同时拿同一张 refresh 来续 (几个标签页、几个进程共用一份令牌), 开着宽限期: 两边拿到同一张, 之后谁续都不掉线。
func TestRefreshReuse_同时续期都不掉线(t *testing.T) {
	h, _ := newSessionHarness(t, withReuseGrace)
	id := h.user("alice", "alice@example.com", strongPassword)
	other := h.start(id).RefreshToken
	token := h.start(id).RefreshToken
	for round := range 3 {
		got := make([]*localaccount.SessionTokens, 6)
		errs := make([]error, len(got))
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() { got[i], errs[i] = h.refresh(token) })
		}
		wg.Wait()
		for i := range got {
			if errs[i] != nil {
				t.Fatalf("第 %d 轮第 %d 个: %v", round, i, errs[i])
			}
			if got[i].RefreshToken != got[0].RefreshToken {
				t.Errorf("第 %d 轮: 第 %d 个拿到另一张 refresh", round, i)
			}
		}
		// 每一方都接着用自己拿到的那一张 (过了宽限期之后也一样)
		h.clk.advance(5 * time.Minute)
		for i := range got {
			if _, err := h.refresh(got[i].RefreshToken); err != nil {
				t.Fatalf("第 %d 轮: 第 %d 个拿着自己那一张再来: %v", round, i, err)
			}
			if i == 0 {
				h.clk.advance(time.Second)
			}
		}
		last, err := h.refresh(got[0].RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		token = last.RefreshToken
	}
	if _, err := h.refresh(other); err != nil {
		t.Errorf("另一台设备掉线了: %v", err)
	}
}

const reuseGrace = 30 * time.Second

func withReuseGrace(c *localaccount.Config) { c.Policy.Sessions.RefreshReuseGrace = reuseGrace }

// 换密钥: 轮换之前发出去的那一张, 由旧密钥 (在 Previous 里) 认得回来; 旧密钥拿掉之后只能按重放处理。
func TestRefreshReuse_换密钥(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for name, c := range map[string]struct {
		after localaccount.KeySet
		ok    bool
	}{
		"旧的移进 Previous": {localaccount.KeySet{Current: k2, Previous: [][]byte{bytes.Repeat([]byte{3}, 32), k1}}, true},
		"旧的拿掉了":         {localaccount.KeySet{Current: k2}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var cfg localaccount.Config
			h, _ := newSessionHarness(t, withReuseGrace, func(c *localaccount.Config) {
				c.Keys.RefreshTokens = localaccount.KeySet{Current: k1}
				cfg = *c
			})
			old := h.start(h.user("alice", "alice@example.com", strongPassword)).RefreshToken
			first, err := h.refresh(old)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Keys.RefreshTokens = c.after
			rotated, err := localaccount.NewAccounts(cfg) // 换了密钥之后重启的那个副本, 共用同一个会话存储
			if err != nil {
				t.Fatal(err)
			}
			again, err := rotated.Sessions.Refresh(context.Background(), localaccount.SessionRefresh{RefreshToken: old})
			if !c.ok {
				if err == nil || !h.ev.has(audit.SessionReplayDetected) {
					t.Fatalf("认不回来的应按重放处理: %v", err)
				}
				return
			}
			if err != nil || again.RefreshToken != first.RefreshToken {
				t.Fatalf("换密钥之后重试: %v, 期望同一张", err)
			}
			// 之后的续期用新密钥
			next, err := rotated.Sessions.Refresh(context.Background(), localaccount.SessionRefresh{RefreshToken: again.RefreshToken})
			if err != nil {
				t.Fatal(err)
			}
			if tok, err := rotated.Sessions.Refresh(context.Background(), localaccount.SessionRefresh{RefreshToken: again.RefreshToken}); err != nil || tok.RefreshToken != next.RefreshToken {
				t.Fatalf("新密钥发的那一张重试: %v", err)
			}
		})
	}
}

// 提升会话换令牌同样处理: 没收到响应、拿旧的那一张与同一个认证结果再来, 交回同一张。
func TestRefreshReuse_提升会话(t *testing.T) {
	ctx := context.Background()
	h, _ := newSessionHarness(t, withReuseGrace)
	id := h.user("alice", "alice@example.com", strongPassword)
	other := h.start(id).RefreshToken
	old := h.start(id).RefreshToken
	h.clk.advance(20 * time.Minute)
	auth := h.proof(id)
	elevate := func(token string, auth localaccount.Authentication) (*localaccount.SessionTokens, error) {
		return h.a.Sessions.Elevate(ctx, localaccount.SessionElevate{RefreshToken: token, Auth: auth})
	}
	first, err := elevate(old, auth)
	if err != nil {
		t.Fatal(err)
	}
	h.clk.advance(5 * time.Second)
	again, err := elevate(old, auth)
	if err != nil || again.RefreshToken != first.RefreshToken || !again.Session.AuthenticatedAt.Equal(first.Session.AuthenticatedAt) {
		t.Fatalf("提升之后重试: %v, 期望同一张、带着提升后的认证信息", err)
	}
	// 与提升同时到的续期 (拿的是同一张旧的): 也交回同一张
	if tok, err := h.refresh(old); err != nil || tok.RefreshToken != first.RefreshToken || !tok.Session.AuthenticatedAt.Equal(first.Session.AuthenticatedAt) {
		t.Fatalf("与提升同时续期: %v", err)
	}
	// 另一次认证的结果、过了宽限期: 只拒绝, 不踢人
	h.clk.advance(2 * time.Second)
	for name, try := range map[string]func() error{
		"另一次认证的结果": func() error { _, err := elevate(old, h.proof(id)); return err },
		"过了宽限期":    func() error { h.clk.advance(reuseGrace); _, err := elevate(old, auth); return err },
	} {
		if err := try(); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if h.ev.has(audit.SessionReplayDetected) {
		t.Error("提升被拒触发了重放处置")
	}
	for name, token := range map[string]string{"提升过的会话": first.RefreshToken, "另一台设备": other} {
		if _, err := h.refresh(token); err != nil {
			t.Errorf("%s 掉线了: %v", name, err)
		}
	}
}

// 续期先到、提升后到 (拿的是同一张旧的): 会话没提升, 提升只拒绝; 拿新的那一张与同一个认证结果再来就成。
func TestRefreshReuse_续期抢在提升之前(t *testing.T) {
	h, _ := newSessionHarness(t, withReuseGrace)
	id := h.user("alice", "alice@example.com", strongPassword)
	old := h.start(id).RefreshToken
	h.clk.advance(time.Minute)
	auth := h.proof(id)
	refreshed, err := h.refresh(old)
	if err != nil {
		t.Fatal(err)
	}
	elevate := func(token string) error {
		_, err := h.a.Sessions.Elevate(context.Background(), localaccount.SessionElevate{RefreshToken: token, Auth: auth})
		return err
	}
	if err := elevate(old); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("会话没提升却报成功: %v", err)
	}
	if err := elevate(refreshed.RefreshToken); err != nil {
		t.Fatalf("拿新的那一张再来: %v", err)
	}
}

// 宽限期内、分辨之后会话刚好被登出 (或下一张刚好被续过): 登出的只拒绝, 不把别的设备踢掉; 续过的按重放。
func TestRefreshReuse_交回之前会话变了(t *testing.T) {
	for name, c := range map[string]struct {
		change func(h *harness, current string) error
		replay bool
	}{
		"刚登出":  {func(h *harness, current string) error { return h.a.Sessions.End(context.Background(), current) }, false},
		"刚被续过": {func(h *harness, current string) error { _, err := h.refresh(current); return err }, true},
	} {
		t.Run(name, func(t *testing.T) {
			hook := &rotateHook{}
			h, _ := newSessionHarness(t, withReuseGrace, func(c *localaccount.Config) { hook.SessionStore, c.Sessions = c.Sessions, hook })
			id := h.user("alice", "alice@example.com", strongPassword)
			other, old := h.start(id).RefreshToken, h.start(id).RefreshToken
			next, err := h.refresh(old)
			if err != nil {
				t.Fatal(err)
			}
			hook.after = func() {
				if err := c.change(h, next.RefreshToken); err != nil {
					t.Error(err)
				}
			}
			if _, err := h.refresh(old); !errors.Is(err, localaccount.CodeInvalidCredentials) {
				t.Fatalf("应拒绝: %v", err)
			}
			if _, err := h.refresh(other); (err != nil) != c.replay || h.ev.has(audit.SessionReplayDetected) != c.replay {
				t.Errorf("另一台设备: %v, 判成重放 = %v, 期望 %v", err, h.ev.has(audit.SessionReplayDetected), c.replay)
			}
		})
	}
}

// rotateHook 下一次轮换 (分辨) 之后跑一次 after。
type rotateHook struct {
	localaccount.SessionStore
	after func()
}

func (s *rotateHook) RotateSession(ctx context.Context, old, next localaccount.RefreshHashes, exp, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	rec, out, err := s.SessionStore.RotateSession(ctx, old, next, exp, at, d)
	runOnce(&s.after)
	return rec, out, err
}

type noUsers struct{ localaccount.UserReader }

func TestNewAccounts_重用宽限的配置(t *testing.T) {
	build := func(grace time.Duration, keys localaccount.KeySet) error {
		cfg := localaccount.Config{Users: noUsers{}, Sessions: memstore.NewSessions(), Keys: localaccount.KeyRing{RefreshTokens: keys},
			IssueAccess: (&issuer{}).issue, Policy: localaccount.Policy{Sessions: localaccount.SessionPolicy{RefreshReuseGrace: grace}}}
		_, err := localaccount.NewAccounts(cfg)
		return err
	}
	good := bytes.Repeat([]byte{1}, 32)
	for name, c := range map[string]struct {
		grace time.Duration
		keys  localaccount.KeySet
		ok    bool
	}{
		"不开, 不用密钥": {0, localaccount.KeySet{}, true},
		"开着":       {10 * time.Second, localaccount.KeySet{Current: good}, true},
		"上限":       {localaccount.MaxRefreshReuseGrace, localaccount.KeySet{Current: good}, true},
		"超过上限":     {localaccount.MaxRefreshReuseGrace + time.Second, localaccount.KeySet{Current: good}, false},
		"不足一秒":     {500 * time.Millisecond, localaccount.KeySet{Current: good}, false},
		"开着却没给密钥":  {10 * time.Second, localaccount.KeySet{}, false},
		"密钥太短":     {10 * time.Second, localaccount.KeySet{Current: good[:31]}, false},
		"旧密钥太短":    {10 * time.Second, localaccount.KeySet{Current: good, Previous: [][]byte{good[:16]}}, false},
	} {
		if err := build(c.grace, c.keys); (err == nil) != c.ok || err != nil && !errors.Is(err, localaccount.CodeMisconfigured) {
			t.Errorf("%s: %v, 期望合法 = %v", name, err, c.ok)
		}
	}
}
