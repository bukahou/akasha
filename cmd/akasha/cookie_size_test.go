package main

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// maxCookieBytes 浏览器对单个 cookie (名字 + 值) 的上限是 4096 字节; 留出余量。
const maxCookieBytes = 4000

// TestParkedRequestFitsInCookies ⭐ /authorize 放行的最长请求, 停车后放进同意页的 cookie
// 不超过浏览器的上限 —— 超了浏览器会悄悄丢掉, 用户点允许时才失败。这条把
// op.MaxAuthorizeQueryLength 与同意页 cookie 的编码膨胀连起来核对。
// 联邦往返的状态 cookie 由上游 provider 写 (要先取到它的发现文档), 同一项核对在
// pkg/idp/federation 的 TestParkedRequestFitsInStateCookie。
func TestParkedRequestFitsInCookies(t *testing.T) {
	const salt = "cookie-size-test-salt-not-a-secret-000000"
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

	gate, err := consent.NewGate(nil, salt, true)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	// 最长的用户编号: 表内主键 (BIGINT) 的最大值的十进制写法
	longest := account.UserID(strconv.FormatInt(math.MaxInt64, 10))
	if err := gate.Ask(w, httptest.NewRequest(http.MethodGet, "/", nil), next, longest, time.Now()); err != nil {
		t.Fatal(err)
	}
	checkCookies(t, "同意页", w)
}

func checkCookies(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%s: 写了 %d 个 cookie", what, len(cookies))
	}
	if n := len(cookies[0].Name) + 1 + len(cookies[0].Value); n > maxCookieBytes {
		t.Errorf("%s 的 cookie 有 %d 字节, 超过 %d", what, n, maxCookieBytes)
	} else {
		t.Logf("%s 的 cookie: %d 字节", what, n)
	}
}
