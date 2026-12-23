package conformance

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// clientAuth 换令牌、撤销时客户端怎么认证。
type clientAuth int

const (
	// authDefault 机密客户端用 Basic, 公开客户端只带 client_id
	authDefault clientAuth = iota
	// authBasic client_secret_basic: id 与 secret 先按表单编码 (RFC 6749 §2.3.1)
	authBasic
	// authPost client_secret_post: 表单里带 client_id 与 client_secret
	authPost
	// authBoth Basic 与表单里的 client_secret 一起 (两种方式并用)
	authBoth
	// authIDOnly 只在表单里带 client_id
	authIDOnly
	// authNone 什么都不带
	authNone
)

// backResponse 一次后信道请求的结果。
type backResponse struct {
	status int
	header http.Header
	raw    string
	fields map[string]any
}

func (r backResponse) str(name string) string {
	v, _ := r.fields[name].(string)
	return v
}

// post 后信道 POST 表单, c 按 auth 认证。
func (s *suite) post(t *testing.T, endpoint string, form url.Values, c ClientFixture, auth clientAuth) backResponse {
	t.Helper()
	if auth == authDefault {
		auth = authBasic
		if c.Secret == "" {
			auth = authIDOnly
		}
	}
	form = cloneValues(form)
	switch auth {
	case authPost:
		form.Set("client_id", c.ID)
		form.Set("client_secret", c.Secret)
	case authBoth:
		form.Set("client_secret", c.Secret)
	case authIDOnly:
		form.Set("client_id", c.ID)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if auth == authBasic || auth == authBoth {
		req.SetBasicAuth(url.QueryEscape(c.ID), url.QueryEscape(c.Secret))
	}
	return s.doBack(t, req)
}

func (s *suite) doBack(t *testing.T, req *http.Request) backResponse {
	t.Helper()
	resp, err := s.back.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读 %s 的响应失败: %v", req.URL, err)
	}
	out := backResponse{status: resp.StatusCode, header: resp.Header, raw: string(raw)}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &out.fields); err != nil {
			t.Fatalf("%s 的响应声称是 JSON 却解析不了: %v: %s", req.URL, err, snippet(string(raw)))
		}
	}
	return out
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// exchange 用授权码换令牌; req 是签发这张码的授权请求。
func (s *suite) exchange(t *testing.T, code string, req authRequest, auth clientAuth) backResponse {
	t.Helper()
	return s.exchangeAs(t, code, req, req.client, auth, nil)
}

// exchangeAs 同 exchange, 由 c 来换; mutate 可以改表单。
func (s *suite) exchangeAs(t *testing.T, code string, req authRequest, c ClientFixture, auth clientAuth, mutate func(url.Values)) backResponse {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {req.pkce.verifier},
		"redirect_uri":  {req.redirect()},
	}
	if req.resource != "" {
		form.Set("resource", req.resource)
	}
	if mutate != nil {
		mutate(form)
	}
	return s.post(t, s.endpoints.token, form, c, auth)
}

// refresh 用 refresh 令牌换一套新的; resource 非空时带上。
func (s *suite) refresh(t *testing.T, refreshToken string, c ClientFixture, resource string) backResponse {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if resource != "" {
		form.Set("resource", resource)
	}
	return s.post(t, s.endpoints.token, form, c, authDefault)
}

// revoke 撤销令牌 (RFC 7009)。
func (s *suite) revoke(t *testing.T, token string, c ClientFixture, auth clientAuth) backResponse {
	t.Helper()
	return s.post(t, s.endpoints.revocation, url.Values{"token": {token}}, c, auth)
}

// refreshScoped 续期时另带要的范围 (RFC 6749 §6)。
func (s *suite) refreshScoped(t *testing.T, refreshToken string, c ClientFixture, scope string) backResponse {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "scope": {scope}}
	return s.post(t, s.endpoints.token, form, c, authDefault)
}

// tokens /token 成功响应里的令牌。
type tokens struct {
	IDToken      string
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int64
	Scope        string
	// hasRefresh 响应里有没有 refresh_token 这个字段
	hasRefresh bool
}

// mustTokens 断言 /token 成功 (RFC 6749 §5.1): 200、不缓存、有访问令牌与 Bearer 类型。
func mustTokens(t *testing.T, r backResponse, why string) tokens {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("%s: /token 返回 %d, 期望 200: %s", why, r.status, snippet(r.raw))
	}
	if cc := r.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("%s: 令牌响应的 Cache-Control = %q, 期望 no-store (RFC 6749 §5.1)", why, cc)
	}
	if p := r.header.Get("Pragma"); p != "no-cache" {
		t.Errorf("%s: 令牌响应的 Pragma = %q, 期望 no-cache (RFC 6749 §5.1)", why, p)
	}
	ts := tokens{
		IDToken: r.str("id_token"), AccessToken: r.str("access_token"), RefreshToken: r.str("refresh_token"),
		TokenType: r.str("token_type"), Scope: r.str("scope"),
	}
	_, ts.hasRefresh = r.fields["refresh_token"]
	if n, ok := r.fields["expires_in"].(float64); ok {
		ts.ExpiresIn = int64(n)
	}
	if ts.AccessToken == "" {
		t.Fatalf("%s: 令牌响应没有 access_token: %s", why, snippet(r.raw))
	}
	if !strings.EqualFold(ts.TokenType, "Bearer") {
		t.Errorf("%s: token_type = %q, 期望 Bearer", why, ts.TokenType)
	}
	if ts.ExpiresIn <= 0 {
		t.Errorf("%s: expires_in = %d, 期望正数", why, ts.ExpiresIn)
	}
	return ts
}

// mustLoginTokens 普通登录的令牌: 另外要有 id_token。
func mustLoginTokens(t *testing.T, r backResponse, why string) tokens {
	t.Helper()
	ts := mustTokens(t, r, why)
	if ts.IDToken == "" {
		t.Fatalf("%s: 普通登录的令牌响应没有 id_token", why)
	}
	return ts
}

// mustTokenError 断言 /token、/revoke 的错误响应 (RFC 6749 §5.2): 状态码与 error 对得上,
// 说明只含规范允许的字符, 不许缓存。
func mustTokenError(t *testing.T, r backResponse, status int, code, why string) {
	t.Helper()
	if r.status != status || r.str("error") != code {
		t.Errorf("%s: 返回 %d %q (%s), 期望 %d %s", why, r.status, r.str("error"), r.str("error_description"), status, code)
	}
	assertProtocolText(t, why+" 的 error_description", r.str("error_description"))
	if cc := r.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("%s: 错误响应的 Cache-Control = %q, 期望 no-store", why, cc)
	}
	if status == http.StatusUnauthorized && r.header.Get("WWW-Authenticate") == "" {
		t.Errorf("%s: 401 没带 WWW-Authenticate (RFC 6749 §5.2)", why)
	}
}

// loginAndExchange 普通登录一次 (不经同意) 并用授权码换令牌。
func (s *suite) loginAndExchange(t *testing.T, c ClientFixture, scope string, user TestUser) (tokens, authRequest) {
	t.Helper()
	req := s.loginRequest(t, c, scope)
	code := s.loginCode(t, s.newBrowser(t), req, user)
	return mustLoginTokens(t, s.exchange(t, code, req, authDefault), "登录后换令牌"), req
}

// fetchDiscovery 取一份发现文档 (path 在 issuer 之下)。
func (s *suite) fetchDiscovery(t *testing.T, path string) map[string]any {
	t.Helper()
	u := strings.TrimSuffix(s.target.Issuer, "/") + path
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := s.doBack(t, req)
	if r.status != http.StatusOK || r.fields == nil {
		t.Fatalf("GET %s: %d %s", u, r.status, snippet(r.raw))
	}
	return r.fields
}

// userinfo 带 Bearer 调 /userinfo; method 是 GET 或 POST。token 为空时不带 Authorization。
func (s *suite) userinfo(t *testing.T, method, token string) backResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.endpoints.userinfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return s.doBack(t, req)
}

// mustUnauthorizedBearer 断言 /userinfo 以 401 拒绝, 带 Bearer 方案的 WWW-Authenticate (RFC 6750 §3)。
func mustUnauthorizedBearer(t *testing.T, r backResponse, why string) {
	t.Helper()
	if r.status != http.StatusUnauthorized {
		t.Errorf("%s: /userinfo 返回 %d, 期望 401: %s", why, r.status, snippet(r.raw))
	}
	if h := r.header.Get("WWW-Authenticate"); !strings.HasPrefix(h, "Bearer") {
		t.Errorf("%s: WWW-Authenticate = %q, 期望 Bearer 方案", why, h)
	}
}

// describe 失败信息里用的简短描述。
func describe(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return snippet(string(b))
}
