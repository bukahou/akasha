package op

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDiscovery_两个地址同一份 OIDC Discovery 与 RFC 8414 的地址给的是同一份文档。
func TestDiscovery_两个地址同一份(t *testing.T) {
	h := newTestHandler(t, HandlerDeps{Issuer: testIssuer, UILocales: []string{"zh-CN", "ja", "en"}})
	mux := http.NewServeMux()
	h.Register(mux)
	get := func(path string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s 返回 %d", path, w.Code)
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	oidc := get("/.well-known/openid-configuration")
	oauth := get("/.well-known/oauth-authorization-server")
	a, _ := json.Marshal(oidc)
	b, _ := json.Marshal(oauth)
	if string(a) != string(b) {
		t.Errorf("两个地址的文档不同:\n%s\n%s", a, b)
	}
	// RFC 8414 §2 的必填项, 与 MCP 客户端要看的几项
	if oauth["issuer"] != testIssuer || oauth["authorization_endpoint"] != testIssuer+"/authorize" ||
		oauth["token_endpoint"] != testIssuer+"/token" || oauth["revocation_endpoint"] != testIssuer+"/revoke" {
		t.Errorf("端点不对: %v", oauth)
	}
	if oauth["authorization_response_iss_parameter_supported"] != true {
		t.Error("没声明授权响应带 iss (RFC 9207)")
	}
	assertContains(t, oauth, "code_challenge_methods_supported", "S256")
	assertContains(t, oauth, "token_endpoint_auth_methods_supported", "none")
	assertContains(t, oauth, "revocation_endpoint_auth_methods_supported", "none")
	assertContains(t, oauth, "prompt_values_supported", "consent")
	for _, tag := range []string{"zh-CN", "ja", "en"} {
		assertContains(t, oauth, "ui_locales_supported", tag)
	}
	// 对照: 没给界面语言时不声明这一项 (不声明一个空列表)
	if _, ok := fetchDiscovery(t)["ui_locales_supported"]; ok {
		t.Error("没给界面语言却声明了 ui_locales_supported")
	}
}

func assertContains(t *testing.T, doc map[string]any, field, want string) {
	t.Helper()
	vals, _ := doc[field].([]any)
	for _, v := range vals {
		if v == want {
			return
		}
	}
	t.Errorf("%s = %v, 缺 %q", field, doc[field], want)
}

// TestAuthorizeResponse_带iss ⭐ RFC 9207: 授权响应 (签码与回投错误) 都带 iss = issuer。
func TestAuthorizeResponse_带iss(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	w := f.authorize(q)
	cw := httptest.NewRecorder()
	f.handler.CompleteAuthorize(cw, httptest.NewRequest(http.MethodGet, "/", nil), locationOf(t, w).Query().Get("next"), f.user.ID)
	ok := locationOf(t, cw)
	if ok.Query().Get("code") == "" || ok.Query().Get("iss") != testIssuer {
		t.Errorf("签码的回跳: %s", ok)
	}

	q.Set("prompt", "none")
	if loc := locationOf(t, f.authorize(q)); loc.Query().Get("error") != ErrCodeLoginRequired || loc.Query().Get("iss") != testIssuer {
		t.Errorf("回投 login_required: %s", loc)
	}
	q.Del("prompt")
	q.Set("response_type", "token")
	if loc := locationOf(t, f.authorize(q)); loc.Query().Get("error") == "" || loc.Query().Get("iss") != testIssuer {
		t.Errorf("回投参数错误: %s", loc)
	}
	dw := httptest.NewRecorder()
	f.handler.DenyAuthorize(dw, httptest.NewRequest(http.MethodGet, "/", nil), "/authorize?"+authorizeQuery(appA, appA.redirect(), verifierA).Encode(), "access_denied", "x")
	if loc := locationOf(t, dw); loc.Query().Get("error") != "access_denied" || loc.Query().Get("iss") != testIssuer {
		t.Errorf("回投拒绝: %s", loc)
	}
}

// TestAuthorize_请求总长上限 停车的请求要放进 cookie: 超过上限在入口就拒, 能回投就回投。
func TestAuthorize_请求总长上限(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	base := len(q.Encode())
	q.Set("state", strings.Repeat("s", MaxAuthorizeQueryLength-base+len("state-123")))
	if n := len(q.Encode()); n != MaxAuthorizeQueryLength {
		t.Fatalf("装置不对: 查询串 %d 字节", n)
	}
	// 正好在上限: 照常去登录
	if w := f.authorize(q); w.Code != http.StatusFound || locationOf(t, w).Path != "/login" {
		t.Errorf("正好在上限: %d %s", w.Code, w.Header().Get("Location"))
	}
	q.Set("state", q.Get("state")+"s")
	w := f.authorize(q)
	loc := locationOf(t, w)
	if w.Code != http.StatusFound || loc.Query().Get("error") != ErrCodeInvalidRequest || loc.Path != "/cb" {
		t.Errorf("超过上限: %d %s", w.Code, loc)
	}
}
