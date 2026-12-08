package op

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAuthorize_停车的断点必须能续跑 ⭐ 停车的断点要过登录页与联邦流程的同一个判据
// (SafeLocalNext); 过不了的 (查询串里有没编码的反斜杠) 若照样停车, 登录页会把它当成不合法的
// next 丢掉, 用户认证完只能看到说明页, 应用也收不到任何响应。这种请求按 invalid_request
// 回投给应用 (此时回调地址已经核对过)。
func TestAuthorize_停车的断点必须能续跑(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	q.Del("state")
	raw := q.Encode() + `&state=a\b`

	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+raw, nil))
	if w.Code != http.StatusFound {
		t.Fatalf("状态码 %d: %s", w.Code, w.Body.String())
	}
	loc := locationOf(t, w)
	if next := loc.Query().Get("next"); loc.Path == "/login" && !SafeLocalNext(next) {
		t.Fatalf("停车的断点过不了 SafeLocalNext (登录完回不到应用): %s", next)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != appA.redirect() {
		t.Fatalf("没有回投给应用: %s", loc)
	}
	if loc.Query().Get("error") != ErrCodeInvalidRequest || loc.Query().Get("state") != `a\b` {
		t.Errorf("回投的错误或 state 不对: %s", loc.RawQuery)
	}

	// 对照: 同一个请求把反斜杠编码成 %5C (RFC 3986) 照常停车, 断点能续跑
	w = httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+strings.ReplaceAll(raw, `\`, "%5C"), nil))
	loc = locationOf(t, w)
	if loc.Path != "/login" || !SafeLocalNext(loc.Query().Get("next")) {
		t.Errorf("编码过的请求没有正常停车: %d %s", w.Code, loc)
	}
}
