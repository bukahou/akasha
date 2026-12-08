package op

import (
	"testing"

	"github.com/bukahou/akasha/internal/login"
)

// newTestHandler 构造协议端点; 没给登录页地址时用 testLoginLinks。
func newTestHandler(t testing.TB, d HandlerDeps) *Handler {
	t.Helper()
	if d.Login.Resume == nil && d.Login.InternalError == "" {
		d.Login = testLoginLinks()
	}
	h, err := NewHandler(d)
	if err != nil {
		t.Fatalf("构造协议端点失败: %v", err)
	}
	return h
}

// testLoginLinks 与装配处相同: 登录页的地址由 login 包生成。
func testLoginLinks() LoginLinks {
	return LoginLinks{
		Resume:        func(next string) string { return login.PageURL(next, "") },
		InternalError: login.PageURL("", login.ReasonInternal),
	}
}

// TestNewHandler_登录页地址必填 没给登录页地址的协议端点建不起来 (每一次授权都要送人去登录页,
// 缺了要到那时才会发现)。
func TestNewHandler_登录页地址必填(t *testing.T) {
	full := testLoginLinks()
	for name, links := range map[string]LoginLinks{
		"都没给":             {},
		"缺 Resume":        {InternalError: full.InternalError},
		"缺 InternalError": {Resume: full.Resume},
	} {
		if _, err := NewHandler(HandlerDeps{Issuer: testIssuer, Login: links}); err == nil {
			t.Errorf("%s: 建成了", name)
		}
	}
	if _, err := NewHandler(HandlerDeps{Issuer: testIssuer, Login: full}); err != nil {
		t.Errorf("给全了却建不起来: %v", err)
	}
}
