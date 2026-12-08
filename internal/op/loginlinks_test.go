package op

import "github.com/bukahou/akasha/internal/login"

// testLoginLinks 与装配处相同: 登录页的地址由 login 包生成。
func testLoginLinks() LoginLinks {
	return LoginLinks{
		Resume:        func(next string) string { return login.PageURL(next, "") },
		InternalError: login.PageURL("", login.ReasonInternal),
	}
}
