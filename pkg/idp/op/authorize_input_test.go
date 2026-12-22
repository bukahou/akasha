package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 授权请求的入口: 参数怎么读 (查询串、表单、解不开的)、多长、哪些值不收, 以及 id_token_hint。

// authorizeRaw 原样的查询串与表单发一次授权请求 (body 非空时按表单 POST)。
func (f *flowFixture) authorizeRaw(method, rawQuery, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/authorize", strings.NewReader(body))
	r.URL.RawQuery = rawQuery
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// mustRedirectError 错误按规范回投给了客户端: 302 到 wantPath, 带 error、state 与 iss, 没有授权码。
func mustRedirectError(t *testing.T, w *httptest.ResponseRecorder, wantPath, code, state string) url.Values {
	t.Helper()
	loc := locationOf(t, w)
	q := loc.Query()
	if w.Code != http.StatusFound || loc.Path != wantPath || q.Get("error") != code || q.Get("code") != "" {
		t.Fatalf("得到 %d %s, 期望回投 %s 到 %s", w.Code, loc, code, wantPath)
	}
	if q.Get("state") != state || q.Get("iss") != testIssuer {
		t.Errorf("回投缺 state 或 iss: %s", loc)
	}
	assertProtocolText(t, "error_description", q.Get("error_description"))
	return q
}

func TestAuthorize_参数的长度与编码(t *testing.T) {
	f := newFlowFixture(t)
	for _, c := range []struct{ name, param, value, code string }{
		{"nonce 太长", "nonce", strings.Repeat("n", 256), ErrCodeInvalidRequest},
		{"nonce 不是合法的 UTF-8", "nonce", "n\xff", ErrCodeInvalidRequest},
		{"scope 不是合法的 UTF-8", "scope", "openid \xc3", ErrCodeInvalidRequest},
		{"state 不是合法的 UTF-8", "state", "s\xfe", ErrCodeInvalidRequest},
		{"resource 太长", "resource", "https://api.example.test/" + strings.Repeat("r", 512), ErrCodeInvalidRequest},
		{"resource 不是合法的 UTF-8", "resource", "https://api.example.test/\xff", ErrCodeInvalidRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := authorizeQuery(appA, appA.redirect(), verifierA)
			q.Set(c.param, c.value)
			mustRedirectError(t, f.authorize(q), "/cb", c.code, q.Get("state"))
		})
	}
	// 对照: 正好到上限的 nonce 一路走通, 原样回到 id_token 里
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	q.Set("nonce", strings.Repeat("字", 85)) // 255 字节
	ts := mustTokenSet(t, f.token(exchangeForm(f.login(t, q, f.user.ID), verifierA, appA.redirect()), &appA))
	if got := verifiedClaims(t, ts.IDToken)["nonce"]; got != q.Get("nonce") {
		t.Errorf("nonce = %v", got)
	}
}

// 登记的本机回调忽略端口: 登记时没超长, 带上端口之后可能超。
func TestAuthorize_回调带上端口之后太长(t *testing.T) {
	f := newConsentFixture(t, &fakeGate{granted: true})
	long := thirdParty.redirects[2]
	q := authorizeQuery(thirdParty, strings.Replace(long, "127.0.0.1", "127.0.0.1:65535", 1), verifierA)
	if n := len(q.Get("redirect_uri")); len(long) > 500 || n <= 500 {
		t.Fatalf("装置不对: 登记 %d 字节, 请求 %d 字节", len(long), n)
	}
	loc := locationOf(t, f.authorize(q))
	if loc.Host != "127.0.0.1:65535" || loc.Query().Get("error") != ErrCodeInvalidRequest {
		t.Errorf("得到 %s", loc)
	}
}

// 查询串或表单里有解不开的键值对: 不悄悄丢掉再继续, 回 invalid_request; 回调不可信时照旧只在本站显示。
func TestAuthorize_查询串解不开(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	for _, bad := range []string{"&ui_locales=100%", "&prompt=none;x", "&resource=https://api.example.test/%zz"} {
		mustRedirectError(t, f.authorizeRaw(http.MethodGet, q.Encode()+bad, ""), "/cb", ErrCodeInvalidRequest, "state-123")
		mustRedirectError(t, f.authorizeRaw(http.MethodPost, "", q.Encode()+bad), "/cb", ErrCodeInvalidRequest, "state-123")
	}
	evil := authorizeQuery(appA, "https://evil.example.test/cb", verifierA)
	if w := f.authorizeRaw(http.MethodGet, evil.Encode()+"&x=%", ""); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Errorf("回调不可信时: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// 停车的断点里有解不开的键值对 (之前的版本停的车): 续跑时同样不丢掉再继续。
func TestCompleteAuthorize_断点解不开(t *testing.T) {
	f := newFlowFixture(t)
	w := httptest.NewRecorder()
	next := "/authorize?" + authorizeQuery(appA, appA.redirect(), verifierA).Encode() + "&prompt=none;x"
	f.handler.CompleteAuthorize(w, httptest.NewRequest(http.MethodGet, "/", nil), next, f.user.ID)
	mustRedirectError(t, w, "/cb", ErrCodeInvalidRequest, "state-123")
}

// OIDC Core §3.1.2.1: /authorize 也收 POST。查询串与表单合在一起算, 同一个参数两边都有就是重复。
func TestAuthorize_POST(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	w := f.authorizeRaw(http.MethodPost, "", q.Encode())
	loc := locationOf(t, w)
	if w.Code != http.StatusFound || loc.Path != "/login" || loc.Query().Get("next") != "/authorize?"+q.Encode() {
		t.Fatalf("POST: %d %s", w.Code, w.Header().Get("Location"))
	}
	cw := httptest.NewRecorder()
	f.handler.CompleteAuthorize(cw, httptest.NewRequest(http.MethodGet, "/", nil), loc.Query().Get("next"), f.user.ID)
	if !gotCode(t, cw) {
		t.Errorf("续跑没有签码: %s", cw.Header().Get("Location"))
	}
	// 一半在查询串、一半在表单
	half := url.Values{"nonce": q["nonce"], "scope": q["scope"]}
	rest := authorizeQuery(appA, appA.redirect(), verifierA)
	rest.Del("nonce")
	rest.Del("scope")
	if loc := locationOf(t, f.authorizeRaw(http.MethodPost, half.Encode(), rest.Encode())); loc.Path != "/login" || loc.Query().Get("next") != "/authorize?"+q.Encode() {
		t.Errorf("分在两处: %s", loc)
	}
	mustRedirectError(t, f.authorizeRaw(http.MethodPost, "nonce=other", q.Encode()), "/cb", ErrCodeInvalidRequest, "state-123")
	// 长度上限按合在一起的算
	q.Set("ui_locales", strings.Repeat("x", MaxAuthorizeQueryLength))
	mustRedirectError(t, f.authorizeRaw(http.MethodPost, "", q.Encode()), "/cb", ErrCodeInvalidRequest, "state-123")
}

func TestAuthorize_不支持与写错的参数(t *testing.T) {
	f := newFlowFixture(t)
	for name, set := range map[string]func(url.Values){
		"response_mode=form_post": func(q url.Values) { q.Set("response_mode", "form_post") },
		"response_mode=fragment":  func(q url.Values) { q.Set("response_mode", "fragment") },
		"response_mode 重复":        func(q url.Values) { q["response_mode"] = []string{"query", "query"} },
		"max_age 不是数":             func(q url.Values) { q.Set("max_age", "abc") },
		"max_age 是负数":             func(q url.Values) { q.Set("max_age", "-1") },
		"max_age 带正号":             func(q url.Values) { q.Set("max_age", "+1") },
		"max_age 重复":              func(q url.Values) { q["max_age"] = []string{"0", "9999"} },
		"id_token_hint 写坏了":       func(q url.Values) { q.Set("id_token_hint", "not-a-token") },
		"id_token_hint 重复":        func(q url.Values) { q["id_token_hint"] = []string{"a", "b"} },
		"缺 response_type":         func(q url.Values) { q.Del("response_type") },
		"response_type 是空的":       func(q url.Values) { q.Set("response_type", "") },
	} {
		t.Run(name, func(t *testing.T) {
			q := authorizeQuery(appA, appA.redirect(), verifierA)
			set(q)
			mustRedirectError(t, f.authorize(q), "/cb", ErrCodeInvalidRequest, "state-123")
		})
	}
	// 对照: 支持的值与空值照常
	for name, set := range map[string]func(url.Values){
		"response_mode=query": func(q url.Values) { q.Set("response_mode", "query") },
		"max_age=0":           func(q url.Values) { q.Set("max_age", "0") },
		"空值等于没给": func(q url.Values) {
			q.Set("max_age", "")
			q.Set("response_mode", "")
			q.Set("id_token_hint", "")
		},
	} {
		q := authorizeQuery(appA, appA.redirect(), verifierA)
		set(q)
		if w := f.authorize(q); locationOf(t, w).Path != "/login" {
			t.Errorf("对照 %s: %d %s", name, w.Code, w.Header().Get("Location"))
		}
	}
}

// id_token_hint (OIDC Core §3.1.2.1): 应用说「要这个人」, 回来的是别人就不签。
func TestAuthorize_id_token_hint(t *testing.T) {
	gate := &fakeGate{granted: true}
	f := newConsentFixture(t, gate)
	other := f.users.add(account.User{InternalID: account.DeriveInternalID("example-provider", "2"), Username: "other", Enabled: true})
	hint := f.loginAndExchange(t, appA, f.user.ID).IDToken
	claims := func(change func(jwt.MapClaims)) string {
		c := verifiedClaims(t, hint)
		change(c)
		return resign(t, typIDToken, c)
	}
	complete := func(q url.Values, user account.UserID) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.handler.CompleteAuthorize(w, httptest.NewRequest(http.MethodGet, "/", nil), "/authorize?"+q.Encode(), user)
		return w
	}

	q := authorizeQuery(appA, appA.redirect(), verifierA)
	// 过期的照样认: 应用手上的 id_token 多半早就过期了
	q.Set("id_token_hint", claims(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }))
	if loc := locationOf(t, f.authorize(q)); loc.Path != "/login" {
		t.Fatalf("带 hint 的请求: %s", loc)
	}
	if !gotCode(t, complete(q, f.user.ID)) {
		t.Error("回来的就是这个人, 没有签码")
	}
	mustRedirectError(t, complete(q, other.ID), "/cb", ErrCodeLoginRequired, "state-123")

	for name, bad := range map[string]string{
		"签给别的客户端":    claims(func(c jwt.MapClaims) { c["aud"] = appB.id }),
		"别处签发的":      claims(func(c jwt.MapClaims) { c["iss"] = "https://elsewhere.example.test" }),
		"访问令牌":       f.loginAndExchange(t, appA, f.user.ID).AccessToken,
		"没有 sub":     claims(func(c jwt.MapClaims) { delete(c, "sub") }),
		"签名被改过":      hint[:len(hint)-6] + "AAAAAA",
		"typ 不是 JWT": resign(t, typAccessToken, verifiedClaims(t, hint)),
	} {
		q := authorizeQuery(appA, appA.redirect(), verifierA)
		q.Set("id_token_hint", bad)
		t.Run(name, func(t *testing.T) {
			mustRedirectError(t, f.authorize(q), "/cb", ErrCodeInvalidRequest, "state-123")
			mustRedirectError(t, complete(q, f.user.ID), "/cb", ErrCodeInvalidRequest, "state-123")
		})
	}

	t.Run("不是同一个人时不去问同意", func(t *testing.T) {
		gate.granted = false
		tp := authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)
		tp.Set("id_token_hint", claims(func(c jwt.MapClaims) {
			c["aud"], c["sub"] = thirdParty.id, PairwiseSub(thirdParty.id, f.user.InternalID, flowSalt)
		}))
		mustRedirectError(t, complete(tp, other.ID), "/cb", ErrCodeLoginRequired, "state-123")
		if len(gate.asked) != 0 {
			t.Error("不会签的授权还去问了同意")
		}
		if !wentToConsent(t, complete(tp, f.user.ID)) {
			t.Error("对照: 是同一个人, 应去同意页")
		}
		// 同意页回来再核一次
		w := httptest.NewRecorder()
		f.approve(w, "/authorize?"+tp.Encode(), other.ID)
		mustRedirectError(t, w, "/cb", ErrCodeLoginRequired, "state-123")
	})
}

// 登记的回调自带查询串时原样保留, 响应的参数接在后面 (RFC 6749 §3.1.2)。
func TestRedirectURL_回调自带的查询串原样保留(t *testing.T) {
	for _, own := range []string{"flag", "z=1&a=2", "x=1;y=2", "p=a%20b", "p=a+b", "%7E=%2f"} {
		for name, build := range map[string]func(string) (string, error){
			"签码": func(u string) (string, error) { return CodeRedirectURL(u, "c1", "s1", testIssuer) },
			"出错": func(u string) (string, error) {
				return ErrorRedirectURL(u, &AuthorizeError{Code: ErrCodeAccessDenied}, "s1", testIssuer)
			},
		} {
			got, err := build("https://app.example.test/cb?" + own)
			if err != nil || !strings.HasPrefix(got, "https://app.example.test/cb?"+own+"&") {
				t.Errorf("%s %q → %q %v", name, own, got, err)
				continue
			}
			added, err := url.ParseQuery(strings.TrimPrefix(got, "https://app.example.test/cb?"+own+"&"))
			if err != nil || added.Get("state") != "s1" || added.Get("iss") != testIssuer {
				t.Errorf("%s %q 追加的参数: %v %v", name, own, added, err)
			}
		}
	}
	if got, _ := CodeRedirectURL("https://app.example.test/cb", "c1", "s1", testIssuer); got != "https://app.example.test/cb?code=c1&iss="+url.QueryEscape(testIssuer)+"&state=s1" {
		t.Errorf("没有自带查询串的变了: %s", got)
	}
}

func TestParseMaxAge(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"0": 0, "3600": time.Hour, "99999999999": maxMaxAge, "99999999999999999999999999": maxMaxAge,
	} {
		if got, err := parseMaxAge(v); err != nil || got == nil || *got != want {
			t.Errorf("max_age=%s → %v %v, 期望 %v", v, got, err, want)
		}
	}
}
