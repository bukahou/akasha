package embedapp_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"

	"github.com/bukahou/akasha/pkg/idp/examples/embedapp"
)

// tokenShape 令牌形状: JWT, 或 40 个字符以上的 base64url / 十六进制串 (授权码、refresh、稳定键都是这种)。
var tokenShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.|[A-Za-z0-9_-]{40,}`)

// checkEventsAndLogs 套件跑完后: 应用记下的事件各种都有; 事件里没有令牌形状的串; 应用的全部日志
// (含身份内核写的) 里没有任何成员的稳定键 (算 pairwise sub 用的, 泄漏了下游就能比对出同一个人)。
func (h *host) checkEventsAndLogs(t *testing.T) {
	logs := h.logs.snapshot()
	seen := map[string]bool{}
	for _, l := range logs {
		if l.msg != "身份内核事件" {
			continue
		}
		key := l.attrs["kind"]
		switch audit.Kind(key) {
		case audit.TokenIssued:
			key += "/" + l.attrs["grant"]
			if l.attrs["resource"] != "" {
				key += "/resource"
			}
		case audit.UpstreamFailed:
			key += "/" + l.attrs["reason"]
		}
		seen[key] = true
		for name, v := range l.attrs {
			if tokenShape.MatchString(v) {
				t.Errorf("事件 %s 的 %s 是令牌形状的串: %q", l.attrs["kind"], name, v)
			}
		}
	}
	for _, want := range []string{
		string(audit.UpstreamSignedIn), string(audit.UpstreamFailed) + "/banned",
		string(audit.ConsentGranted), string(audit.ConsentDenied), string(audit.ConsentRevoked),
		string(audit.TokenIssued) + "/authorization_code", string(audit.TokenIssued) + "/refresh_token",
		string(audit.TokenIssued) + "/authorization_code/resource",
	} {
		if !seen[want] {
			t.Errorf("套件跑完没有记下 %s 事件 (记下的: %v)", want, seen)
		}
	}

	rows, err := h.db.QueryContext(t.Context(), `SELECT stable_key FROM members`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil || len(keys) == 0 {
		t.Fatalf("成员的稳定键: %d 个 (%v)", len(keys), err)
	}
	for _, l := range logs {
		text := l.msg
		for k, v := range l.attrs {
			text += " " + k + "=" + v
		}
		for _, k := range keys {
			if strings.Contains(text, k) {
				t.Errorf("日志里有成员的稳定键: %q", l.msg)
			}
		}
	}
}

// checkMount 端点在 /oauth 下, 发现文档仍在根下; 根下没有协议端点与库的托管页。
func (h *host) checkMount(t *testing.T) {
	c := plainClient(t)
	for path, want := range map[string]int{
		"/.well-known/openid-configuration":       http.StatusOK,
		"/.well-known/oauth-authorization-server": http.StatusOK,
		embedapp.Mount + "/jwks":                  http.StatusOK,
		"/jwks":                                   http.StatusNotFound,
		"/authorize":                              http.StatusNotFound,
		"/consent":                                http.StatusNotFound,
		"/account/authorized-apps":                http.StatusNotFound,
	} {
		resp, err := c.Get(h.issuer + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: %d, 期望 %d", path, resp.StatusCode, want)
		}
	}
	resp, err := c.PostForm(h.issuer+"/token", url.Values{"grant_type": {"authorization_code"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /token (根下): %d, 期望没有这个端点", resp.StatusCode)
	}
	var doc map[string]any
	resp, err = c.Get(h.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != h.issuer || doc["authorization_endpoint"] != h.issuer+embedapp.Mount+"/authorize" ||
		doc["token_endpoint"] != h.issuer+embedapp.Mount+"/token" || doc["jwks_uri"] != h.issuer+embedapp.Mount+"/jwks" {
		t.Errorf("发现文档: issuer %v, authorize %v, token %v, jwks %v", doc["issuer"], doc["authorization_endpoint"], doc["token_endpoint"], doc["jwks_uri"])
	}
}

// checkTicketOwner 同意凭证只对拿到它的那个成员有效: bob 在应用里提交 alice 的同意凭证 (经应用的表单,
// 带 bob 自己会话的跨站令牌) 被拒, 不签授权码; alice 自己提交成功。
func (h *host) checkTicketOwner(t *testing.T) {
	alice, bob := h.browser(t), h.browser(t)
	aliceUser := conformance.TestUser{Key: "ticket-alice-" + rand.Text(), Email: "alice@example.test", Name: "Alice"}
	bobUser := conformance.TestUser{Key: "ticket-bob-" + rand.Text(), Email: "bob@example.test", Name: "Bob"}

	page := h.consentPageFor(t, alice, aliceUser)
	// 同意界面不许被嵌进框架 (点击劫持); 允许之后的 302 去回调来源, form-action 要放行它
	if csp := page.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(csp, "https://partner.example.test") || page.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("同意界面的安全头: CSP %q, X-Frame-Options %q", csp, page.Header.Get("X-Frame-Options"))
	}
	aliceFields := formFields(conformance.Body(t, page))
	bobFields := formFields(conformance.Body(t, h.consentPageFor(t, bob, bobUser)))

	stolen := url.Values{"ticket": {aliceFields.Get("ticket")}, "next": {aliceFields.Get("next")},
		"csrf": {bobFields.Get("csrf")}, "decision": {"allow"}}
	resp := bob.PostForm(t, h.issuer+"/authorize/consent", stolen)
	if resp.StatusCode != http.StatusBadRequest {
		loc, _ := resp.Location()
		t.Errorf("bob 提交 alice 的同意凭证: %d %v, 期望 400 (凭证不是给他的)", resp.StatusCode, loc)
	}
	// 跨站: alice 的凭证配别人的跨站令牌, 应用自己先挡下
	forged := url.Values{"ticket": {aliceFields.Get("ticket")}, "csrf": {"not-" + aliceFields.Get("csrf")}, "decision": {"allow"}}
	if resp := alice.PostForm(t, h.issuer+"/authorize/consent", forged); resp.StatusCode != http.StatusForbidden {
		t.Errorf("跨站令牌不对: %d, 期望 403", resp.StatusCode)
	}
	// 对照: alice 自己提交
	aliceFields.Set("decision", "allow")
	done := conformance.MustLocation(t, alice.PostForm(t, h.issuer+"/authorize/consent", aliceFields))
	if done.Query().Get("code") == "" || !strings.HasPrefix(done.String(), h.target.ThirdParty.RedirectURI) {
		t.Errorf("alice 自己允许之后到了 %s, 期望带授权码回到客户端", done)
	}
}

// consentPageFor 用 user 登录, 发一个要问同意的授权请求, 返回应用画的同意界面。
func (h *host) consentPageFor(t *testing.T, b *conformance.Browser, user conformance.TestUser) *http.Response {
	t.Helper()
	login := b.Get(t, h.issuer+embedapp.Mount+"/authorize?"+authorizeQuery(h.target.ThirdParty, rand.Text(), "").Encode())
	back := h.signIn(t, b, login, user)
	page := b.Get(t, h.issuer+conformance.MustLocation(t, back).RequestURI())
	if page.StatusCode != http.StatusOK {
		t.Fatalf("同意界面: %d %s", page.StatusCode, conformance.Body(t, page))
	}
	return page
}

// checkSuspendedContinue 应用的会话还在, 成员却已被停用: 续跑回投 access_denied (state 原样), 不签授权码。
func (h *host) checkSuspendedContinue(t *testing.T) {
	b := h.browser(t)
	user := conformance.TestUser{Key: "suspended-" + rand.Text(), Email: "s@example.test", Name: "S"}
	// 先登录一次 (建成员与会话)
	login := b.Get(t, h.issuer+embedapp.Mount+"/authorize?"+authorizeQuery(h.target.Login, "st-first", "").Encode())
	b.Get(t, h.issuer+conformance.MustLocation(t, h.signIn(t, b, login, user)).RequestURI())
	h.disableUser(t, user)

	resume := conformance.MustLocation(t, b.Get(t, h.issuer+embedapp.Mount+"/authorize?"+authorizeQuery(h.target.Login, "st-suspended", "").Encode()))
	target := conformance.MustLocation(t, b.Get(t, h.issuer+resume.RequestURI()))
	if target.Query().Get("error") != "access_denied" || target.Query().Get("state") != "st-suspended" || target.Query().Has("code") {
		t.Errorf("停用的成员续跑: %s, 期望回投 access_denied", target)
	}
}

// checkMaxAge 登录时刻超出 max_age 时, 应用让成员重新登录; 重新登录之后签出授权码。
// 登录时刻为零值或在将来时身份内核拒绝。
func (h *host) checkMaxAge(t *testing.T) {
	ctx := t.Context()
	b := h.browser(t)
	user := conformance.TestUser{Key: "max-age-" + rand.Text(), Email: "m@example.test", Name: "M"}
	login := b.Get(t, h.issuer+embedapp.Mount+"/authorize?"+authorizeQuery(h.target.Login, "st-1", "").Encode())
	b.Get(t, h.issuer+conformance.MustLocation(t, h.signIn(t, b, login, user)).RequestURI())

	time.Sleep(1100 * time.Millisecond)
	resume := conformance.MustLocation(t, b.Get(t, h.issuer+embedapp.Mount+"/authorize?"+authorizeQuery(h.target.Login, "st-2", "1").Encode()))
	toLogin := conformance.MustLocation(t, b.Get(t, h.issuer+resume.RequestURI()))
	if toLogin.Path != "/login" {
		t.Fatalf("一秒多以前登录、max_age=1: 到了 %s, 期望重新登录", toLogin)
	}
	back := h.signInVia(t, b, toLogin.RequestURI(), user)
	done := conformance.MustLocation(t, b.Get(t, h.issuer+conformance.MustLocation(t, back).RequestURI()))
	if done.Query().Get("code") == "" || done.Query().Get("state") != "st-2" {
		t.Errorf("重新登录之后: %s, 期望带授权码回到客户端", done)
	}

	member := h.memberOf(t, user).ID
	handle := resume.Query().Get("next")
	for name, at := range map[string]time.Time{"零值": {}, "在将来": time.Now().Add(time.Hour)} {
		if _, err := h.app.Engine().ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: member, At: at}); err == nil ||
			errors.Is(err, idp.ErrReauthenticate) {
			t.Errorf("登录时刻%s: %v, 期望被拒", name, err)
		}
	}
}

// checkKeyPersisted 签名私钥存在应用的库里: 用同一个库文件再装配一次, 公布的是同一把公钥。
func (h *host) checkKeyPersisted(t *testing.T) {
	kids := func(handler http.Handler) []string {
		rec := getBody(handler, embedapp.Mount+"/jwks")
		var set struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if err := json.Unmarshal(rec, &set); err != nil {
			t.Fatalf("公钥集: %v (%s)", err, rec)
		}
		var out []string
		for _, k := range set.Keys {
			out = append(out, k.Kid)
		}
		return out
	}
	before := kids(h.app.Handler())
	after := kids(h.newApp(t).Handler())
	if len(before) != 1 || len(after) != 1 || before[0] != after[0] {
		t.Errorf("重新装配前后的公钥: %v → %v, 期望同一把", before, after)
	}
}

// ---- 工具 ----

// browser 套件用的浏览器 (带 cookie、不自动跟随跳转)。借套件的入口拿一个。
func (h *host) browser(t *testing.T) *conformance.Browser {
	t.Helper()
	return conformance.NewBrowser(t, h.target.HTTP.Transport)
}

// getBody 不经网络调一次 handler, 返回响应体。
func getBody(handler http.Handler, path string) []byte {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Body.Bytes()
}

func authorizeQuery(c conformance.ClientFixture, state, maxAge string) url.Values {
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI}, "scope": {"openid"},
		"state": {state}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
	}
	if maxAge != "" {
		q.Set("max_age", maxAge)
	}
	return q
}

func plainClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
