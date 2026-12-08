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
		id, c := f.ask(t, 42)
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
	id, c := g.ask(t, 42)
	body := g.show(id, "en", c).Body.String()
	if strings.Contains(body, "calls itself") || strings.Contains(body, "A client from") ||
		!strings.Contains(body, "<strong>Third Party</strong> wants to access <strong>Example API</strong>") {
		t.Errorf("名单里的客户端的同意页变了: %s", body)
	}
}

// TestErrorPages_按网址认的客户端不可用 三种语言; 状态码照传; 不缓存。
func TestErrorPages_按网址认的客户端不可用(t *testing.T) {
	f := newFixture(t)
	pages, err := NewErrorPages(f.bundle)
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
	if _, err := NewErrorPages(nil); err == nil {
		t.Error("没有文案包也建成了")
	}
}
