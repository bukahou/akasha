package federation

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/rp"
)

// refreshing 取到一次发现文档之后, 在后台按很短的间隔刷新。
func refreshing(t *testing.T) (*fakeUpstream, *OIDCProvider) {
	t.Helper()
	up := newFakeUpstream(t)
	p := newTestProvider(t, up, spySafeNext, false)
	p.log = slog.New(slog.DiscardHandler)
	p.refresh = refreshPolicy{interval: 5 * time.Millisecond, retry: 5 * time.Millisecond}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { p.MaintainDiscovery(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("ctx 取消之后刷新没有停下")
		}
	})
	waitFor(t, 5*time.Second, "取到发现文档", func() bool { return p.Ready() == nil })
	return up, p
}

// authURLOf 现在出发会去上游的哪个授权页。
func authURLOf(t *testing.T, p *OIDCProvider) string {
	t.Helper()
	target, err := p.client.Load().Begin(discardResponse{}, "", rp.AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	base, _, _ := strings.Cut(target, "?")
	return base
}

func (u *fakeUpstream) waitMoreDiscovery(t *testing.T, n int) {
	t.Helper()
	start, _ := u.hits()
	waitFor(t, 5*time.Second, "又取了几次发现文档", func() bool { now, _ := u.hits(); return now >= start+n })
}

// 上游换了端点: 不用重启, 刷新之后就用新的。内容没变时不换 (已缓存的验签公钥留着)。
func TestDiscovery_刷新后用新的端点(t *testing.T) {
	up, p := refreshing(t)
	before := p.client.Load()
	up.waitMoreDiscovery(t, 3)
	if p.client.Load() != before {
		t.Error("发现文档没变也换掉了")
	}
	up.set(func(u *fakeUpstream) {
		u.discovery = func(doc map[string]any) { doc["authorization_endpoint"] = u.srv.URL + "/moved" }
	})
	waitFor(t, 5*time.Second, "换用新的授权端点", func() bool { return authURLOf(t, p) == up.srv.URL+"/moved" })
}

// 上游开始声明授权响应会带 iss: 刷新之后就按新的声明核对。
func TestDiscovery_刷新后开始要求iss(t *testing.T) {
	up, p := refreshing(t)
	before := p.client.Load()
	up.set(func(u *fakeUpstream) {
		u.discovery = func(doc map[string]any) { doc["authorization_response_iss_parameter_supported"] = true }
	})
	waitFor(t, 5*time.Second, "换用新的发现文档", func() bool { return p.client.Load() != before })
}

// 刷新失败、issuer 对不上、缺端点的新文档: 都留着旧的, 上游照常可用; 恢复之后接着刷新。
func TestDiscovery_刷新失败留着旧的(t *testing.T) {
	for name, broken := range map[string]func(u *fakeUpstream){
		"取不到": func(u *fakeUpstream) { u.discoveryDown = true },
		"issuer 对不上": func(u *fakeUpstream) {
			u.discovery = func(doc map[string]any) {
				doc["issuer"], doc["authorization_endpoint"] = "https://evil.example.test", "https://evil.example.test/auth"
			}
		},
		"缺令牌端点": func(u *fakeUpstream) { u.discovery = func(doc map[string]any) { delete(doc, "token_endpoint") } },
		"缺公钥地址": func(u *fakeUpstream) { u.discovery = func(doc map[string]any) { delete(doc, "jwks_uri") } },
	} {
		t.Run(name, func(t *testing.T) {
			up, p := refreshing(t)
			before := p.client.Load()
			up.set(broken)
			up.waitMoreDiscovery(t, 3)
			if p.client.Load() != before || p.Ready() != nil {
				t.Errorf("换掉了旧的, 或报成不可用 (%v)", p.Ready())
			}
			up.set(func(u *fakeUpstream) {
				u.discoveryDown = false
				u.discovery = func(doc map[string]any) { doc["authorization_endpoint"] = u.srv.URL + "/moved" }
			})
			waitFor(t, 5*time.Second, "恢复之后换用新的端点", func() bool { return authURLOf(t, p) == up.srv.URL+"/moved" })
		})
	}
}
