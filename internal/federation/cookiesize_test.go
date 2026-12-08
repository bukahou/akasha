package federation

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/op"
)

// maxCookieBytes 浏览器对单个 cookie (名字 + 值) 的上限是 4096 字节; 留出余量。
const maxCookieBytes = 4000

// TestParkedRequestFitsInStateCookie ⭐ /authorize 放行的最长请求停车后放进联邦往返的
// 状态 cookie, 不超过浏览器的上限 —— 超了浏览器会悄悄丢掉, 用户在上游登录完回来才失败。
// 这条把 op.MaxAuthorizeQueryLength 与状态 cookie 的编码膨胀连起来核对。
// (同意页 cookie 的同一项核对在 cmd/akasha 里。)
func TestParkedRequestFitsInStateCookie(t *testing.T) {
	q := url.Values{
		"response_type": {"code"}, "client_id": {"example-client"}, "redirect_uri": {"https://app.example.test/cb"},
		"scope": {"openid email profile offline_access"}, "nonce": {"n"}, "code_challenge": {strings.Repeat("c", 43)},
		"code_challenge_method": {"S256"}, "resource": {"https://api.example.test/mcp"}, "ui_locales": {"ja en"},
		"prompt": {"consent"}, "login_hint": {"someone@example.test"},
	}
	q.Set("state", strings.Repeat("s", op.MaxAuthorizeQueryLength-len(q.Encode())-len("&state=")))
	if n := len(q.Encode()); n != op.MaxAuthorizeQueryLength {
		t.Fatalf("装置不对: 查询串 %d 字节", n)
	}
	next := "/authorize?" + q.Encode()

	up := newFakeUpstream(t)
	p := newTestProvider(t, up, op.SafeLocalNext, true)
	if err := p.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if _, err := p.Begin(w, next, false); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("写了 %d 个 cookie", len(cookies))
	}
	if !strings.Contains(cookies[0].Value, ".") {
		t.Fatal("装置不对: 不是状态 cookie")
	}
	if n := len(cookies[0].Name) + 1 + len(cookies[0].Value); n > maxCookieBytes {
		t.Errorf("联邦往返的 cookie 有 %d 字节, 超过 %d", n, maxCookieBytes)
	} else {
		t.Logf("联邦往返的 cookie: %d 字节", n)
	}
}
