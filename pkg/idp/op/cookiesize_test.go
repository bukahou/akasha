package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// maxCookieBytes 浏览器对单个 cookie (名字 + 值) 的上限是 4096 字节; 留出余量。
const maxCookieBytes = 4000

// TestParkedRequestFitsInConsentCookie_最长的用户编号 ⭐ /authorize 放行的最长请求停车后, 与最长的
// 用户编号 (account.MaxUserIDBytes) 一起放进同意页的 cookie, 仍不超过浏览器的上限 —— 超了浏览器会
// 悄悄丢掉, 用户点允许时才失败。编号的形状随应用 (akasha 是整数, 别的应用可能更长), 所以按上限核对。
func TestParkedRequestFitsInConsentCookie_最长的用户编号(t *testing.T) {
	const salt = "cookie-size-test-salt-not-a-secret-000000"
	q := url.Values{
		"response_type": {"code"}, "client_id": {"example-client"}, "redirect_uri": {"https://app.example.test/cb"},
		"scope": {"openid email profile offline_access"}, "nonce": {"n"}, "code_challenge": {strings.Repeat("c", 43)},
		"code_challenge_method": {"S256"}, "resource": {"https://api.example.test/mcp"}, "ui_locales": {"ja en"},
		"prompt": {"consent"}, "login_hint": {"someone@example.test"},
	}
	q.Set("state", strings.Repeat("s", MaxAuthorizeQueryLength-len(q.Encode())-len("&state=")))
	if n := len(q.Encode()); n != MaxAuthorizeQueryLength {
		t.Fatalf("装置不对: 查询串 %d 字节", n)
	}
	gate, err := consent.NewGate(nil, salt, true)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	longest := account.UserID(strings.Repeat("u", account.MaxUserIDBytes))
	if err := gate.Ask(w, httptest.NewRequest(http.MethodGet, "/", nil), "/authorize?"+q.Encode(), longest, time.Now()); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("写了 %d 个 cookie", len(cookies))
	}
	if n := len(cookies[0].Name) + 1 + len(cookies[0].Value); n > maxCookieBytes {
		t.Errorf("同意页的 cookie 有 %d 字节, 超过 %d", n, maxCookieBytes)
	} else {
		t.Logf("同意页的 cookie: %d 字节", n)
	}
}
