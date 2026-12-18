package federation

import (
	"errors"
	"strings"
	"testing"
)

// TestOIDCUpstream_Build 由说明构造上游: 回调地址由 issuer 与前缀推出; 显式给的回调地址 scheme 与主机
// 必须与 issuer 相同, 否则构造失败; 名字只认 URL 路径里安全的形状; 身份键默认是名字。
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
	explicit.RedirectURL, explicit.IdentityKey, explicit.CookiePrefix, explicit.CookiePath =
		"https://idp.example.test/custom/cb", "https://upstream.example.test", "app_fed_", "/custom/"
	if p, err := explicit.Build(host); err != nil || p.cfg.RedirectURL != explicit.RedirectURL || p.identityKey != explicit.IdentityKey ||
		p.cfg.CookiePrefix != "app_fed_" || p.cfg.CookiePath != "/custom/" {
		t.Errorf("显式给的参数没有照用: %v", err)
	}
	for name, redirect := range map[string]string{
		"别的主机": "https://evil.example.test/oauth/federation/up/callback",
		"http": "http://idp.example.test/oauth/federation/up/callback",
		"端口不同": "https://idp.example.test:8443/oauth/federation/up/callback",
		"相对地址": "/oauth/federation/up/callback",
	} {
		bad := up
		bad.RedirectURL = redirect
		if _, err := bad.Build(host); !errors.Is(err, errRedirectHost) {
			t.Errorf("%s (%s): %v, 期望 errRedirectHost", name, redirect, err)
		}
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
