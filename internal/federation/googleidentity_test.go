package federation

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestGoogleUpstream_身份 Google 上游交给 account 的身份: provider 是 "google", Subject 取自上游
// id_token 的 sub (期望值写成字面量)。
//
// 两者一起决定 internal_id = SHA256(provider \0 subject): 名字改了、或 Subject 换成别的字段 (邮箱、
// 上游的 access token 等), 每个人的 internal_id 都会变, 各下游的 sub 随之全变。
//
// 用的是 Google 的完整参数 (GoogleSettings.OIDC(): 名字、范围、prompt), 只有上游的 issuer 换成
// 本地的假 OIDC 服务; 状态 cookie、PKCE、nonce、验 id_token 都走真实的 pkg/idp/rp。
func TestGoogleUpstream_身份(t *testing.T) {
	up := newFakeUpstream(t)
	// 虚构的 21 位数字 (Google sub 的形态)
	const subject = "109876543210987654321"
	up.set(func(u *fakeUpstream) {
		u.identity.subject = subject
		u.identity.email = "google-user@example.test"
	})
	settings := GoogleSettings{
		ClientID: fakeUpstreamClientID, ClientSecret: "client-secret-not-real", Issuer: "https://akasha.example.test",
		CookieSecret: testCookieSecret, FlowTTL: 10 * time.Minute, SafeNext: spySafeNext,
	}
	o := settings.OIDC()
	if o.Name != "google" || o.IssuerURL != "https://accounts.google.com" {
		t.Fatalf("Google 的参数: 名字 %q, issuer %q", o.Name, o.IssuerURL)
	}
	o.IssuerURL = up.srv.URL
	p, err := NewOIDCProvider(o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "google" {
		t.Errorf("Name() = %q, 期望 google", p.Name())
	}
	if err := p.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}

	begin := httptest.NewRecorder()
	authURL, err := p.Begin(begin, fixtureNext)
	if err != nil {
		t.Fatal(err)
	}
	q := up.sawAuthURL(t, authURL)
	cb := httptest.NewRequest(http.MethodGet, "/federation/google/callback?code=xyz&state="+q.Get("state"), nil)
	for _, c := range begin.Result().Cookies() {
		cb.AddCookie(c)
	}
	id, next, err := p.Complete(httptest.NewRecorder(), cb)
	if err != nil {
		t.Fatalf("回调失败: %v", err)
	}
	if id.Provider != "google" {
		t.Errorf("身份的 Provider = %q, 期望 google", id.Provider)
	}
	if id.Subject != subject {
		t.Errorf("身份的 Subject = %q, 期望上游 id_token 的 sub %q", id.Subject, subject)
	}
	if id.Email != "google-user@example.test" || !id.EmailVerified || next != fixtureNext {
		t.Errorf("身份 = %+v, next = %q", id, next)
	}
}
