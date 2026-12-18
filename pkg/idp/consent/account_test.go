package consent

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// signIn 上游登录成功、要去「已授权的应用」页: 返回发下的凭证 cookie。
func (f *fixture) signIn(t *testing.T, userID account.UserID) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	f.h.CompleteSignIn(w, httptest.NewRequest(http.MethodGet, "/federation/x/callback", nil), AccountPageNext, userID)
	if w.Code != http.StatusFound || w.Header().Get("Location") != accountPagePath {
		t.Fatalf("登录后没跳到已授权的应用页: %d %s", w.Code, w.Header().Get("Location"))
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("写了 %d 个 cookie", len(cookies))
	}
	return cookies[0]
}

func (f *fixture) apps(lang string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, accountPagePath, nil)
	if lang != "" {
		r.Header.Set("Accept-Language", lang)
	}
	return f.do(r, cookies...)
}

func (f *fixture) revoke(form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, accountRevokePath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return f.do(r, cookies...)
}

func (f *fixture) seed(t *testing.T) {
	t.Helper()
	at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	for _, r := range []*Record{
		{UserID: "42", ClientID: "tp", Resource: "https://api.example.test/mcp", Scope: "api.read", CreatedAt: at},
		{UserID: "42", ClientID: "tp", Resource: "https://api.example.test/mcp", Scope: "api.write", CreatedAt: at.Add(time.Hour)},
		{UserID: "42", ClientID: "tp", Resource: "", Scope: "openid email", CreatedAt: at},
		{UserID: "42", ClientID: "gone-client", Resource: "https://gone.example.test/mcp", Scope: "", CreatedAt: at},
		{UserID: "7", ClientID: "tp", Resource: "https://api.example.test/mcp", Scope: "someone-else", CreatedAt: at},
	} {
		if err := f.store.Insert(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAccountPage_要先登录 没有凭证 → 去登录页, next 指回这一页; 凭证只管 /account/ 这一段路径。
func TestAccountPage_要先登录(t *testing.T) {
	f := newFixture(t)
	w := f.apps("")
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/login?next=%2Faccount%2Fauthorized-apps" {
		t.Errorf("没有凭证: %d %s", w.Code, w.Header().Get("Location"))
	}
	c := f.signIn(t, "42")
	if c.Path != "/account/" || c.MaxAge != 600 || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("凭证 cookie 属性不对: %+v", c)
	}
	if strings.Contains(c.Value, "42") && strings.Count(c.Value, ".") != 4 {
		t.Error("凭证没有加密")
	}
	if w := f.apps("", c); w.Code != http.StatusOK {
		t.Errorf("有凭证: %d", w.Code)
	}
	// 同意页的凭证拿来用: 解不开
	_, consentCookie := f.ask(t, "42")
	consentCookie.Name = accountCookieName
	if w := f.apps("", consentCookie); w.Code != http.StatusFound {
		t.Errorf("同意页的凭证被这一页认了: %d", w.Code)
	}
	if !IsAccountPageNext(AccountPageNext) || IsAccountPageNext(AccountPageNext+"?x=1") || IsAccountPageNext("/authorize?x") {
		t.Error("IsAccountPageNext 的判断不对")
	}
}

// TestAccountPage_列出与撤销 ⭐ 列出自己的仍有效的同意 (按客户端与资源合并);
// 撤销 = 作废凭证 + 写撤销时刻, 别的不动。
func TestAccountPage_列出与撤销(t *testing.T) {
	f := newFixture(t)
	f.seed(t)
	c := f.signIn(t, "42")
	w := f.apps("en", c)
	body := w.Body.String()
	for _, want := range []string{"Third Party", "Example API", "api.read api.write", "Identity only", "email openid",
		"gone-client", "https://gone.example.test/mcp", "2026-01-02 03:04 UTC", "Some One (someone@example.test)"} {
		if !strings.Contains(body, want) {
			t.Errorf("已授权的应用页缺 %q", want)
		}
	}
	if strings.Contains(body, "someone-else") {
		t.Error("列出了别人的同意")
	}
	if n := strings.Count(body, `action="/account/authorized-apps/revoke"`); n != 3 {
		t.Errorf("列了 %d 行, 期望 3 (同一客户端同一资源的两次同意合成一行)", n)
	}
	csrf := csrfOf(t, body)

	resp := f.revoke(url.Values{"csrf": {csrf}, "client_id": {"tp"}, "resource": {"https://api.example.test/mcp"}}, c)
	if resp.Code != http.StatusSeeOther || resp.Header().Get("Location") != accountPagePath+"?revoked=1" {
		t.Fatalf("撤销之后: %d %s", resp.Code, resp.Header().Get("Location"))
	}
	if got := strings.Join(f.grants.calls, ","); got != "tp|https://api.example.test/mcp,tp|https://api.example.test/mcp" {
		t.Errorf("作废凭证的调用 = %s (撤销前后各一次)", got)
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp"); len(recs) != 0 {
		t.Error("撤销后同意仍有效")
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", ""); len(recs) != 1 {
		t.Error("撤销波及了同一客户端的另一个授权")
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "7", "tp", "https://api.example.test/mcp"); len(recs) != 1 {
		t.Error("撤销波及了别人")
	}
	if len(f.store.recs) != 5 {
		t.Error("撤销删了行 (应当只写撤销时刻)")
	}
	afterReq := httptest.NewRequest(http.MethodGet, accountPagePath+"?revoked=1", nil)
	afterReq.Header.Set("Accept-Language", "en")
	after := f.do(afterReq, c).Body.String()
	if !strings.Contains(after, "Revoked.") || strings.Contains(after, "api.read api.write") {
		t.Error("撤销后页面没更新")
	}
}

// TestAccountPage_撤销必须被拒 没凭证、防跨站令牌不对 → 什么都不动。
func TestAccountPage_撤销必须被拒(t *testing.T) {
	f := newFixture(t)
	f.seed(t)
	c := f.signIn(t, "42")
	form := url.Values{"csrf": {strings.Repeat("0", 64)}, "client_id": {"tp"}, "resource": {"https://api.example.test/mcp"}}
	if w := f.revoke(form, c); w.Code != http.StatusBadRequest {
		t.Errorf("防跨站令牌不对: %d", w.Code)
	}
	form.Set("csrf", csrfOf(t, f.apps("", c).Body.String()))
	if w := f.revoke(form); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Errorf("没凭证: %d %s", w.Code, w.Header().Get("Location"))
	}
	other := f.signIn(t, "7") // 另一个人的凭证配这个人的令牌
	if w := f.revoke(form, other); w.Code != http.StatusBadRequest {
		t.Errorf("别人的凭证配这个令牌: %d", w.Code)
	}
	if len(f.grants.calls) != 0 {
		t.Fatalf("被拒的请求作废了凭证: %v", f.grants.calls)
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp"); len(recs) != 2 {
		t.Fatal("被拒的请求撤销了同意")
	}
	// 对照: 凭证与令牌都对, 能撤销
	if w := f.revoke(form, c); w.Code != http.StatusSeeOther {
		t.Errorf("对照: %d", w.Code)
	}
}

// TestAccountPage_作废凭证失败 作废失败时报错, 且同意没被撤销 (这一行还在, 用户可以再点)。
func TestAccountPage_作废凭证失败(t *testing.T) {
	f := newFixture(t)
	f.seed(t)
	c := f.signIn(t, "42")
	csrf := csrfOf(t, f.apps("", c).Body.String())
	f.grants.err = errors.New("注入")
	w := f.revoke(url.Values{"csrf": {csrf}, "client_id": {"tp"}, "resource": {"https://api.example.test/mcp"}}, c)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("作废失败时返回 %d", w.Code)
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp"); len(recs) != 2 {
		t.Error("作废失败了, 同意却已撤销 —— 这一行从页面上消失, 用户没法再点")
	}
}

// TestAccountPage_三种语言 每种语言渲染一次; 没有授权时显示空状态。
func TestAccountPage_三种语言(t *testing.T) {
	f := newFixture(t)
	marks := map[string]struct{ title, empty string }{
		"zh-CN": {"已授权的应用", "你还没有授权过任何应用。"},
		"ja":    {"許可したアプリ", "まだ許可したアプリはありません。"},
		"en":    {"Authorized apps", "You have not authorized any apps yet."},
	}
	c := f.signIn(t, "42")
	for _, lang := range f.bundle.Languages() {
		tag := lang.Tag()
		body := f.apps(tag, c).Body.String()
		if !strings.Contains(body, marks[tag].title) || !strings.Contains(body, marks[tag].empty) {
			t.Errorf("%s: 页面不是这种语言", tag)
		}
		assertNoKeyLeak(t, tag, body)
		for other, m := range marks {
			if other != tag && strings.Contains(body, m.empty) {
				t.Errorf("%s: 混进了 %s 的文案", tag, other)
			}
		}
	}
	f.seed(t)
	for _, lang := range f.bundle.Languages() {
		body := f.apps(lang.Tag(), c).Body.String()
		assertNoKeyLeak(t, lang.Tag()+" (有授权)", body)
		if !strings.Contains(body, "Third Party") {
			t.Errorf("%s: 有授权时没列出来", lang.Tag())
		}
	}
	// 提示页 (失效、出错, 以及注入给协议核心与联邦流程的几种) 各语言也渲染一次
	for _, lang := range f.bundle.Languages() {
		for _, key := range noticeKeys {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Accept-Language", lang.Tag())
			f.h.renderMessage(w, r, http.StatusBadRequest, key)
			assertNoKeyLeak(t, lang.Tag()+" "+key, w.Body.String())
			if strings.Contains(w.Body.String(), key) {
				t.Errorf("%s: 说明页露出了键 %s", lang.Tag(), key)
			}
		}
	}
}

// TestDenySignIn 账号被封禁: 回登录页说明原因, 不进这一页。
func TestDenySignIn(t *testing.T) {
	f := newFixture(t)
	w := httptest.NewRecorder()
	f.h.DenySignIn(w, httptest.NewRequest(http.MethodGet, "/", nil), AccountPageNext, "access_denied", "")
	if w.Header().Get("Location") != "/login?error=banned" || len(w.Result().Cookies()) != 0 {
		t.Errorf("封禁时: %s, cookie %v", w.Header().Get("Location"), w.Result().Cookies())
	}
}
