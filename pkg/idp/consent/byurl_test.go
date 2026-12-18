package consent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestConsent_按网址认的客户端 以 client_id 网址的主机告诉用户「这是谁」, 自称的名字标明未经核实并转义;
// 三种语言都有; 名单里的客户端的页面不出现这一段。
func TestConsent_按网址认的客户端(t *testing.T) {
	f := newFixture(t)
	f.op.prompt.ClientByURL = true
	f.op.prompt.ClientName = "client.example.test"
	f.op.prompt.ClaimedName = `Evil <b>Name</b> & "co"`
	marks := map[string][]string{
		"zh-CN": {"来自 <strong>client.example.test</strong> 的客户端请求代你访问 <strong>Example API</strong>", "它自称「", "没有经过核实"},
		"ja":    {"<strong>client.example.test</strong> のクライアントが", "と名乗っています", "確認されていません"},
		"en":    {"A client from <strong>client.example.test</strong> wants to access <strong>Example API</strong>", "It calls itself", "has not been verified"},
	}
	for lang, wants := range marks {
		id, c := f.ask(t, "42")
		body := f.show(id, lang, c).Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s: 缺 %q", lang, want)
			}
		}
		if strings.Contains(body, "<b>Name</b>") || !strings.Contains(body, "Evil &lt;b&gt;Name&lt;/b&gt; &amp; &#34;co&#34;") {
			t.Errorf("%s: 自称的名字没转义", lang)
		}
		// 自称的名字不出现在「谁在请求」那一句里
		if strings.Contains(body, "<strong>Evil") {
			t.Errorf("%s: 自称的名字被当成了客户端名", lang)
		}
		assertNoKeyLeak(t, lang, body)
	}

	// 对照: 名单里的客户端, 页面没有这一段 (输出与以前相同)
	g := newFixture(t)
	id, c := g.ask(t, "42")
	body := g.show(id, "en", c).Body.String()
	if strings.Contains(body, "calls itself") || strings.Contains(body, "A client from") ||
		!strings.Contains(body, "<strong>Third Party</strong> wants to access <strong>Example API</strong>") {
		t.Errorf("名单里的客户端的同意页变了: %s", body)
	}
}

// TestErrorPages_按网址认的客户端不可用 三种语言; 状态码照传; 不缓存。
func TestErrorPages_按网址认的客户端不可用(t *testing.T) {
	f := newFixture(t)
	pages, err := NewNoticePages(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		uiLocales, accept string
		status            int
		want              string
	}{
		{"zh-CN", "en", http.StatusBadRequest, "无法确认发起这次授权的客户端"},
		{"", "ja", http.StatusServiceUnavailable, "クライアントを確認できません"},
		{"", "", http.StatusBadRequest, "could not be verified"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/authorize", nil)
		if tc.accept != "" {
			r.Header.Set("Accept-Language", tc.accept)
		}
		pages.ClientMetadataUnavailable(w, r, tc.status, tc.uiLocales)
		body := w.Body.String()
		if w.Code != tc.status || !strings.Contains(body, tc.want) || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%+v: %d %q %s", tc, w.Code, w.Header().Get("Cache-Control"), body)
		}
		if strings.Contains(body, "authorize.client_unavailable") {
			t.Error("页面露出了文案键")
		}
	}
	if _, err := NewNoticePages(nil); err == nil {
		t.Error("没有文案包也建成了")
	}
}

// TestNoticePages_各种提示页 每种提示页: 状态码、ui_locales 优先于浏览器语言、不缓存、不露键名;
// 授权错误页的细节经模板转义。缺文案键时构造失败。
func TestNoticePages_各种提示页(t *testing.T) {
	f := newFixture(t)
	pages, err := NewNoticePages(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		status int
		show   func(w http.ResponseWriter, r *http.Request)
		want   string // ja 的文案片段
	}{
		{"authorize-invalid", http.StatusBadRequest, func(w http.ResponseWriter, r *http.Request) {
			pages.AuthorizeInvalid(w, r, "ja", `invalid_request: <b>"x"</b>`)
		}, "このアクセスの要求は正しくない"},
		{"logged-out", http.StatusOK, func(w http.ResponseWriter, r *http.Request) { pages.LoggedOut(w, r, "ja") }, "ログアウトしました"},
		{"server-error", http.StatusInternalServerError, func(w http.ResponseWriter, r *http.Request) { pages.ServerError(w, r, "ja") }, "サーバーでエラー"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Language", "en")
		c.show(w, r)
		body := w.Body.String()
		if w.Code != c.status || w.Header().Get("Content-Language") != "ja" || !strings.Contains(body, c.want) ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q %q", c.name, w.Code, w.Header().Get("Content-Language"), body)
		}
		assertNoKeyLeak(t, c.name, body)
		if strings.Contains(body, "<b>") {
			t.Errorf("%s: 细节没有转义", c.name)
		}
	}
	// 不认识的上游名: 没有 ui_locales, 按浏览器语言
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Accept-Language", "zh-CN")
	pages.UnknownProvider(w, r)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "不支持这种登录方式") {
		t.Errorf("unknown-provider: %d %s", w.Code, w.Body.String())
	}

	// 缺一个键 (例如加了新的提示页却忘了写文案) 时构造失败
	saved := noticeKeys
	t.Cleanup(func() { noticeKeys = saved })
	noticeKeys = append(append([]string(nil), saved...), "notice.no_such_key")
	if _, err := NewNoticePages(f.bundle); err == nil {
		t.Error("缺文案键也建成了")
	}
}
