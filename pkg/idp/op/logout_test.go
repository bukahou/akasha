package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.yaml.in/yaml/v3"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/i18n"
)

const (
	logoutClient = "example-app"
	logoutOther  = "other-app"
	logoutTarget = "https://app.example.test/bye"
)

// newLogoutMux 两个登记了登出回跳地址的 client。pages 可选 (不给 = 已登出页回纯文本)。
func newLogoutMux(t *testing.T, pages ...NoticePages) *http.ServeMux {
	t.Helper()
	var entries []client.Client
	for id, bye := range map[string]string{logoutClient: logoutTarget, logoutOther: "https://other.example.test/bye"} {
		entries = append(entries, client.Client{
			ClientID: id, ClientType: client.TypePublic, Name: id,
			RedirectURIs:           []string{"https://" + id + ".example.test/cb"},
			PostLogoutRedirectURIs: []string{bye},
		})
	}
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := client.NewRegistryFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := HandlerDeps{Clients: reg, Verifier: testVerifier{}, Issuer: testIssuer}
	if len(pages) > 0 {
		d.Pages = pages[0]
	}
	h := newTestHandler(t, d)
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// logoutHint 一张 id_token_hint (已过期也照样用于识别, 见 idTokenHint)。
func logoutHint(t *testing.T, typ, iss, aud string) string {
	t.Helper()
	tok, err := testSigner{}.SignClaims(typ, jwt.MapClaims{
		"iss": iss, "aud": aud, "sub": "s", "exp": time.Now().Add(-time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestEndSession_回跳的判据 ⭐ 能确定 client 且地址在它的白名单里才回跳; 任何一步不确定都
// 只显示已登出页。每条拒绝都配一条通过的对照。
func TestEndSession_回跳的判据(t *testing.T) {
	mux := newLogoutMux(t)
	hint := logoutHint(t, typIDToken, testIssuer, logoutClient)
	cases := []struct {
		name     string
		query    string
		redirect bool
	}{
		{"client_id + 白名单地址 + state", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget) + "&state=st", true},
		{"只有 id_token_hint", "id_token_hint=" + hint + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget), true},
		{"client_id 与 hint 一致", "client_id=" + logoutClient + "&id_token_hint=" + hint + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget), true},
		{"client_id 与 hint 不一致", "client_id=" + logoutOther + "&id_token_hint=" + hint + "&post_logout_redirect_uri=" + url.QueryEscape("https://other.example.test/bye"), false},
		{"hint 是 access_token", "id_token_hint=" + logoutHint(t, typAccessToken, testIssuer, logoutClient) + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget), false},
		{"hint 的 iss 不是本服务", "id_token_hint=" + logoutHint(t, typIDToken, "https://other-issuer.example.test", logoutClient) + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget), false},
		{"地址重复", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget) + "&post_logout_redirect_uri=" + url.QueryEscape("https://evil.example.test/"), false},
		{"client_id 重复", "client_id=" + logoutClient + "&client_id=" + logoutOther + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget), false},
		{"state 重复", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget) + "&state=a&state=b", false},
		{"ui_locales 重复", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget) + "&ui_locales=ja&ui_locales=en", false},
		{"带 ui_locales 照常回跳", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget) + "&ui_locales=ja", true},
		{"地址不在白名单", "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape("https://evil.example.test/"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/end_session?"+c.query, nil))
			assertLogout(t, w, c.redirect)
		})
	}
}

// TestEndSession_POST表单 表单读不出来时不退回用网址里的参数去跳; 正常的表单照常回跳。
func TestEndSession_POST表单(t *testing.T) {
	mux := newLogoutMux(t)
	good := "client_id=" + logoutClient + "&post_logout_redirect_uri=" + url.QueryEscape(logoutTarget)
	post := func(target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	t.Run("正常的表单", func(t *testing.T) { assertLogout(t, post("/end_session", good), true) })
	t.Run("表单读不出来", func(t *testing.T) { assertLogout(t, post("/end_session?"+good, "state=%zz"), false) })
}

// assertLogout 回跳时 302 到登记的地址; 不回跳时显示原样的已登出页。
func assertLogout(t *testing.T, w *httptest.ResponseRecorder, redirect bool) {
	t.Helper()
	if !redirect {
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" || w.Body.String() != loggedOutText {
			t.Errorf("期望只显示已登出页, 实际 %d Location=%q", w.Code, w.Header().Get("Location"))
		}
		return
	}
	if w.Code != http.StatusFound {
		t.Fatalf("期望 302 回跳, 实际 %d", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Scheme+"://"+loc.Host+loc.Path != logoutTarget {
		t.Errorf("回跳到 %q, 期望 %s", w.Header().Get("Location"), logoutTarget)
	}
}

// TestEndSession_已登出页的语言 已登出页按 ui_locales 挑语言, 再看浏览器语言;
// ui_locales 重复时当没提供 (也不回跳)。
func TestEndSession_已登出页的语言(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := consent.NewNoticePages(bundle)
	if err != nil {
		t.Fatal(err)
	}
	mux := newLogoutMux(t, pages)
	for _, c := range []struct{ query, accept, want string }{
		{"ui_locales=ja", "en", "ja"},
		{"ui_locales=fr+zh-CN", "ja", "zh-CN"},
		{"", "zh-CN", "zh-CN"},
		{"ui_locales=ja&ui_locales=en", "zh-CN", "zh-CN"},
		{"", "", "en"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/end_session?"+c.query, nil)
		if c.accept != "" {
			r.Header.Set("Accept-Language", c.accept)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Language") != c.want || !strings.Contains(w.Body.String(), "AKASHA") {
			t.Errorf("%q (Accept-Language %q): %d Content-Language=%q, 期望 %s", c.query, c.accept, w.Code,
				w.Header().Get("Content-Language"), c.want)
		}
	}
}

// 查询串或表单里有解不开的键值对: 只显示已登出页, 不丢掉它们再照样回跳。
func TestEndSession_解不开的键值对(t *testing.T) {
	mux := newLogoutMux(t)
	good := url.Values{"client_id": {logoutClient}, "post_logout_redirect_uri": {logoutTarget}}.Encode()
	send := func(method, rawQuery, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/end_session", strings.NewReader(body))
		r.URL.RawQuery = rawQuery
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	assertLogout(t, send(http.MethodGet, good, ""), true) // 对照
	for _, bad := range []string{"&state=a;b", "&state=100%"} {
		assertLogout(t, send(http.MethodGet, good+bad, ""), false)
		assertLogout(t, send(http.MethodPost, "", good+bad), false)
		assertLogout(t, send(http.MethodPost, bad[1:], good), false)
	}
}
