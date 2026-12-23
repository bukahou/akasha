package signinapp_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// 口令登录按请求来源计失败: 同一个来源拿一个口令去撞很多账号, 到了门槛之后这个来源的登录都被限 (口令对的也一样);
// 来源是对端地址 (IPv6 按 /64), 自称的转发头不认。对照: 别的来源照常登录。
func TestSignInApp_同一来源撞很多账号被限(t *testing.T) {
	ta := newTestApp(t)
	ta.register("kate", "kate@example.com", "kate's long passphrase")
	signInFrom := func(remote, identifier, password string, header ...string) int {
		t.Helper()
		form := url.Values{"identifier": {identifier}, "password": {password}}
		r := httptest.NewRequest(http.MethodPost, "/login/password", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		ta.app.Handler().ServeHTTP(w, r)
		return w.Code
	}

	const sprayer, elsewhere = "198.51.100.7:4321", "203.0.113.9:4321"
	for name, from := range map[string]func(i int) string{
		"IPv4 的同一个地址":         func(int) string { return sprayer },
		"IPv6 的同一个 /64 里换着地址": func(i int) string { return fmt.Sprintf("[2001:db8::%x]:4321", i+1) },
	} {
		threshold := ta.app.LocalAccounts().ThrottleRules().SourceThreshold
		for i := range threshold {
			if got := signInFrom(from(i), fmt.Sprintf("nobody%02d", i), "Summer2030!"); got != http.StatusUnauthorized {
				t.Fatalf("%s: 第 %d 次喷洒得到 %d, 期望 401", name, i+1, got)
			}
		}
		if got := signInFrom(from(threshold), "kate", "kate's long passphrase"); got != http.StatusTooManyRequests {
			t.Errorf("%s: 到了门槛之后, 同一来源的登录得到 %d, 期望 429", name, got)
		}
	}
	if got := signInFrom(sprayer, "kate", "kate's long passphrase", "X-Forwarded-For", "203.0.113.50", "X-Real-IP", "203.0.113.50"); got != http.StatusTooManyRequests {
		t.Errorf("自称别的来源 (转发头) 就绕过了: %d, 期望 429", got)
	}
	if got := signInFrom(elsewhere, "kate", "kate's long passphrase"); got != http.StatusSeeOther {
		t.Errorf("对照: 别的来源登录得到 %d, 期望 303", got)
	}
}
