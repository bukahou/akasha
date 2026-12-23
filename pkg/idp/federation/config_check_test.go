package federation

import (
	"errors"
	"strings"
	"testing"
)

func buildOne(t *testing.T, change func(u *OIDCUpstream)) error {
	t.Helper()
	u := OIDCUpstream{Name: "corp", IssuerURL: "https://idp.example.test", ClientID: "c", ClientSecret: "s"}
	change(&u)
	_, _, err := BuildUpstreams([]OIDCUpstream{u}, testHostSettings())
	return err
}

func testHostSettings() HostSettings {
	return HostSettings{Issuer: "https://app.example.test", CookieSecret: testCookieSecret, SafeNext: spySafeNext}
}

// 配错的上游在装配时就拒绝, 错误里有上游的名字; 现在合法的写法照常。
func TestBuildUpstreams_核对上游的配置(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://accounts.google.com": true, "https://idp.example.test/realms/main": true, "https://idp.example.test/": true,
		"http://localhost:8080/realms/main": true, "http://127.0.0.1:9000": true, "http://[::1]:9000": true, "https://10.0.0.8": true,
		"": false, "idp.example.test": false, "//idp.example.test": false, "/realms/main": false, "https://": false,
		"http://idp.example.test": false, "http://localhost.example.test": false, "ftp://idp.example.test": false,
		"https://idp.example.test?tenant=a": false, "https://idp.example.test?": false, "https://idp.example.test#x": false, "https://user:pw@idp.example.test": false,
		"https://idp.example.test\n": false,
	} {
		err := buildOne(t, func(u *OIDCUpstream) { u.IssuerURL = issuer })
		if ok != (err == nil) {
			t.Errorf("issuer %q → %v, 期望通过 = %v", issuer, err, ok)
		}
		if err != nil && (!errors.Is(err, ErrUpstreamIssuer) || !strings.Contains(err.Error(), "corp") || strings.Contains(err.Error(), ":pw@")) {
			t.Errorf("issuer %q 的错误没说清是哪个上游, 或带出了口令: %v", issuer, err)
		}
	}
	for name, tc := range map[string]struct {
		scopes []string
		ok     bool
	}{
		"没给 (用默认的)": {nil, true}, "有 openid": {[]string{"openid", "email"}, true}, "写在一个串里": {[]string{"openid email"}, true},
		"只有邮箱": {[]string{"email", "profile"}, false}, "大小写不同": {[]string{"OpenID"}, false},
	} {
		if err := buildOne(t, func(u *OIDCUpstream) { u.Scopes = tc.scopes }); tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrUpstreamScopes)) {
			t.Errorf("%s: %v, 期望通过 = %v", name, err, tc.ok)
		}
	}
	if _, _, err := BuildUpstreams([]OIDCUpstream{Google("c", "s")}, testHostSettings()); err != nil {
		t.Errorf("Google 的现成配置: %v", err)
	}
}

// 身份键相同而 issuer 不同: 两个上游里编号相同的人会登进同一个账号, 拒绝。同一个 issuer 的两个客户端可以共用。
func TestBuildUpstreams_身份键不能跨issuer共用(t *testing.T) {
	a := OIDCUpstream{Name: "one", IdentityKey: "corp", IssuerURL: "https://one.example.test", ClientID: "c", ClientSecret: "s"}
	b := OIDCUpstream{Name: "two", IdentityKey: "corp", IssuerURL: "https://two.example.test", ClientID: "c", ClientSecret: "s"}
	var ue *UpstreamSetupError
	if _, _, err := BuildUpstreams([]OIDCUpstream{a, b}, testHostSettings()); !errors.Is(err, ErrSharedIdentityKey) || !errors.As(err, &ue) || ue.Upstream != "two" ||
		!strings.Contains(err.Error(), "one") {
		t.Errorf("键相同、issuer 不同 → %v", err)
	}
	implicit := b
	implicit.Name, implicit.IdentityKey = "corp", "" // 没给身份键的用名字当键
	if _, _, err := BuildUpstreams([]OIDCUpstream{a, implicit}, testHostSettings()); !errors.Is(err, ErrSharedIdentityKey) {
		t.Errorf("名字恰好是别人的身份键 → %v", err)
	}
	b.IssuerURL = a.IssuerURL
	if _, _, err := BuildUpstreams([]OIDCUpstream{a, b}, testHostSettings()); err != nil {
		t.Errorf("同一个 issuer 的两个客户端 → %v", err)
	}
}
