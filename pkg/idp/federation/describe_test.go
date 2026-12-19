package federation

import (
	"errors"
	"strings"
	"testing"
)

// TestOIDCUpstream_Build 由说明构造上游: 回调地址只由 issuer 与前缀推出 (底层的 OIDCSettings 显式给的只能
// 与它完全相同); CookiePath 必须是回调路径的前缀; 名字只认 URL 路径里安全的形状; 身份键默认是名字。
func TestOIDCUpstream_Build(t *testing.T) {
	host := HostSettings{Issuer: "https://idp.example.test", Mount: "/oauth", CookieSecret: strings.Repeat("k", 32), SafeNext: spySafeNext}
	up := OIDCUpstream{Name: "up", IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s"}

	p, err := up.Build(host)
	if err != nil {
		t.Fatal(err)
	}
	if p.cfg.RedirectURL != "https://idp.example.test/oauth/federation/up/callback" || p.cfg.CookiePath != "/oauth/federation/" ||
		p.cfg.CookiePrefix != DefaultCookiePrefix || p.identityKey != "up" || p.cfg.FlowTTL != DefaultFlowTTL ||
		strings.Join(p.cfg.Scopes, " ") != "openid email profile" {
		t.Errorf("推出的参数: 回调 %s, cookie %s %s, 身份键 %s, 时限 %s, 范围 %v", p.cfg.RedirectURL, p.cfg.CookiePrefix,
			p.cfg.CookiePath, p.identityKey, p.cfg.FlowTTL, p.cfg.Scopes)
	}

	explicit := up
	explicit.IdentityKey, explicit.CookiePrefix, explicit.CookiePath = "https://upstream.example.test", "app_fed_", "/oauth/"
	if p, err := explicit.Build(host); err != nil || p.identityKey != explicit.IdentityKey ||
		p.cfg.CookiePrefix != "app_fed_" || p.cfg.CookiePath != "/oauth/" {
		t.Errorf("显式给的参数没有照用: %v", err)
	}
	// CookiePath 不是回调路径的前缀: 状态 cookie 不随回调发送, 构造失败
	for _, path := range []string{"/custom/", "/oauth/federation/other/", "/oauth/federation/up/start"} {
		bad := up
		bad.CookiePath = path
		if _, err := bad.Build(host); !errors.Is(err, errCookiePath) {
			t.Errorf("CookiePath %q: %v, 期望 errCookiePath", path, err)
		}
	}
	// 底层的 OIDCSettings: 显式给的回调地址只能与推出的完全相同
	settings := OIDCSettings{Name: "up", IssuerURL: up.IssuerURL, ClientID: "c", ClientSecret: "s", Issuer: host.Issuer, Mount: host.Mount,
		CookieSecret: host.CookieSecret, SafeNext: spySafeNext}
	for name, redirect := range map[string]string{
		"别的主机": "https://evil.example.test/oauth/federation/up/callback",
		"http": "http://idp.example.test/oauth/federation/up/callback",
		"端口不同": "https://idp.example.test:8443/oauth/federation/up/callback",
		"相对地址": "/oauth/federation/up/callback",
		"路径不同": "https://idp.example.test/custom/cb",
	} {
		bad := settings
		bad.RedirectURL = redirect
		if _, err := NewOIDCProvider(bad); !errors.Is(err, errRedirectHost) {
			t.Errorf("%s (%s): %v, 期望 errRedirectHost", name, redirect, err)
		}
	}
	same := settings
	same.RedirectURL = "https://idp.example.test/oauth/federation/up/callback"
	if _, err := NewOIDCProvider(same); err != nil {
		t.Errorf("与推出的相同的回调地址: %v", err)
	}
	for _, name := range []string{"", "Up", "a/b", "a b", "../x", "-x"} {
		bad := up
		bad.Name = name
		if _, err := bad.Build(host); !errors.Is(err, errUpstreamName) {
			t.Errorf("名字 %q: %v, 期望 errUpstreamName", name, err)
		}
	}
}

// TestGoogle_说明 Google 的说明与 GoogleSettings.OIDC 是同一组值 (名字、issuer、范围、prompt)。
func TestGoogle_说明(t *testing.T) {
	g := Google("id", "secret")
	o := GoogleSettings{ClientID: "id", ClientSecret: "secret"}.OIDC()
	if g.Name != o.Name || g.IssuerURL != o.IssuerURL || g.Prompt != o.Prompt || strings.Join(g.Scopes, " ") != strings.Join(o.Scopes, " ") ||
		g.ClientID != "id" || g.ClientSecret != "secret" || g.IdentityKey != "" {
		t.Errorf("Google() = %+v, GoogleSettings.OIDC() = %+v", g, o)
	}
}
