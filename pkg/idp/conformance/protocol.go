package conformance

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
)

// maxHops 浏览器在被测服务内部最多跟随几次跳转。
const maxHops = 10

// pkce 一对 PKCE verifier 与 S256 challenge (RFC 7636 §4.1、§4.2)。
type pkce struct {
	verifier, challenge string
}

func newPKCE(t *testing.T) pkce {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return pkceFor(base64.RawURLEncoding.EncodeToString(raw))
}

func pkceFor(verifier string) pkce {
	sum := sha256.Sum256([]byte(verifier))
	return pkce{verifier: verifier, challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// randomToken 一个随机串 (state、nonce 用)。
func randomToken(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// authRequest 一个授权请求。
type authRequest struct {
	client   ClientFixture
	scope    string
	resource string
	prompt   string
	state    string
	nonce    string
	// redirectURI 空 = client.RedirectURI
	redirectURI string
	pkce        pkce
	// mutate 在生成查询串之后改它 (构造不合规的请求)
	mutate func(q url.Values)
}

func (r authRequest) redirect() string {
	if r.redirectURI != "" {
		return r.redirectURI
	}
	return r.client.RedirectURI
}

func (r authRequest) query() url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {r.client.ID},
		"redirect_uri":          {r.redirect()},
		"code_challenge":        {r.pkce.challenge},
		"code_challenge_method": {"S256"},
	}
	for name, v := range map[string]string{
		"scope": r.scope, "resource": r.resource, "prompt": r.prompt, "state": r.state, "nonce": r.nonce,
	} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if r.mutate != nil {
		r.mutate(q)
	}
	return q
}

// loginRequest 普通登录的授权请求 (带 state、nonce、PKCE)。
func (s *suite) loginRequest(t *testing.T, c ClientFixture, scope string) authRequest {
	t.Helper()
	return authRequest{client: c, scope: scope, state: randomToken(t), nonce: randomToken(t), pkce: newPKCE(t)}
}

// resourceRequest 给资源的授权请求 (带 state、PKCE, 不带 nonce)。
func (s *suite) resourceRequest(t *testing.T, c ClientFixture) authRequest {
	t.Helper()
	return authRequest{client: c, scope: s.target.Resource.Scope, resource: s.target.Resource.URI,
		state: randomToken(t), pkce: newPKCE(t)}
}

// landing 浏览器走完一段之后停在哪里。
type landing struct {
	// callback 被送回了客户端的回调 (带授权码或错误)
	callback *url.URL
	// page 停在被测服务的一个页面上 (200)
	page *http.Response
}

// startAuthorize 浏览器打开授权地址, 返回被测服务的响应。
func (s *suite) startAuthorize(t *testing.T, b *Browser, req authRequest) *http.Response {
	t.Helper()
	u, err := url.Parse(s.endpoints.authorize)
	if err != nil {
		t.Fatal(err)
	}
	u.RawQuery = req.query().Encode()
	return b.Get(t, u.String())
}

// authorize 授权请求 → 被测服务送去确认身份 → SignIn → 跟随到停下为止。
func (s *suite) authorize(t *testing.T, b *Browser, req authRequest, user TestUser) landing {
	t.Helper()
	resp := s.startAuthorize(t, b, req)
	loc := MustLocation(t, resp)
	if !sameOrigin(loc, s.issuer) {
		t.Fatalf("授权请求没有被送去被测服务确认身份, 而是去了 %s", loc)
	}
	return s.settle(t, b, s.target.SignIn(t, b, resp, user), req.redirect())
}

// consent 在同意页上点允许或拒绝, 跟随到停下为止。
func (s *suite) consent(t *testing.T, b *Browser, page *http.Response, allow bool, redirectURI string) landing {
	t.Helper()
	return s.settle(t, b, s.target.Consent(t, b, page, allow), redirectURI)
}

// settle 从 resp 起跟随被测服务内部的跳转, 直到被送回客户端的回调或停在一个页面上。
func (s *suite) settle(t *testing.T, b *Browser, resp *http.Response, redirectURI string) landing {
	t.Helper()
	for range maxHops {
		if !isRedirect(resp.StatusCode) {
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("浏览器停在 %s: %d %s", resp.Request.URL, resp.StatusCode, snippet(Body(t, resp)))
			}
			return landing{page: resp}
		}
		loc := MustLocation(t, resp)
		if sameEndpoint(loc, redirectURI) {
			return landing{callback: loc}
		}
		if !sameOrigin(loc, s.issuer) {
			t.Fatalf("被测服务把浏览器送去了 %s (既不是它自己, 也不是客户端的回调 %s)", loc, redirectURI)
		}
		resp = b.Get(t, loc.String())
	}
	t.Fatalf("在被测服务内部跳转超过 %d 次", maxHops)
	return landing{}
}

// mustCode 断言被送回了回调且带授权码; state 原样、iss 是 issuer (RFC 9207)。
func (s *suite) mustCode(t *testing.T, l landing, req authRequest) string {
	t.Helper()
	if l.callback == nil {
		t.Fatalf("没有回到客户端的回调, 停在 %s: %s", l.page.Request.URL, snippet(Body(t, l.page)))
	}
	q := l.callback.Query()
	if q.Get("error") != "" {
		t.Fatalf("回调带了错误 %s: %s", q.Get("error"), q.Get("error_description"))
	}
	if q.Get("state") != req.state {
		t.Errorf("回调的 state = %q, 期望原样回传 %q", q.Get("state"), req.state)
	}
	if q.Get("iss") != s.target.Issuer {
		t.Errorf("回调的 iss = %q, 期望 %q (RFC 9207)", q.Get("iss"), s.target.Issuer)
	}
	code := q.Get("code")
	if code == "" {
		t.Fatalf("回调没有授权码: %s", l.callback)
	}
	return code
}

// mustCallbackError 断言被送回了回调且带错误 code; state 原样、iss 是 issuer、没有授权码。
func (s *suite) mustCallbackError(t *testing.T, loc *url.URL, req authRequest, code string) {
	t.Helper()
	if loc == nil {
		t.Fatalf("没有回到客户端的回调, 期望回投 %s", code)
	}
	if !sameEndpoint(loc, req.redirect()) {
		t.Fatalf("跳到了 %s, 期望回投到客户端的回调 %s", loc, req.redirect())
	}
	q := loc.Query()
	if q.Get("error") != code {
		t.Errorf("回调的 error = %q (%s), 期望 %q", q.Get("error"), q.Get("error_description"), code)
	}
	if q.Get("state") != req.state {
		t.Errorf("回调的 state = %q, 期望原样回传 %q", q.Get("state"), req.state)
	}
	if q.Get("iss") != s.target.Issuer {
		t.Errorf("回调的 iss = %q, 期望 %q (RFC 9207)", q.Get("iss"), s.target.Issuer)
	}
	if q.Has("code") {
		t.Error("出错的回调带了授权码")
	}
	assertProtocolText(t, "error_description", q.Get("error_description"))
}

// mustConsentPage 断言停在了被测服务的页面上 (同意页), 没有直接回到回调。
func mustConsentPage(t *testing.T, l landing, why string) *http.Response {
	t.Helper()
	if l.page == nil {
		t.Fatalf("%s: 期望先问同意, 却直接回到了回调 %s", why, l.callback)
	}
	return l.page
}

// loginCode 不经同意的授权 (客户端免同意, 或同意过): 一路走到回调, 返回授权码。
func (s *suite) loginCode(t *testing.T, b *Browser, req authRequest, user TestUser) string {
	t.Helper()
	return s.mustCode(t, s.authorize(t, b, req, user), req)
}

// assertProtocolText RFC 6749 §4.1.2.1 / §5.2: error_description 只用 %x20-21 / %x23-5B / %x5D-7E。
func assertProtocolText(t *testing.T, what, v string) {
	t.Helper()
	for _, r := range v {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			t.Errorf("%s 含 RFC 6749 不允许的字符 %q: %q", what, r, v)
			return
		}
	}
}
