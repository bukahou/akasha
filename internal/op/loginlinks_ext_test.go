package op_test

import (
	"github.com/bukahou/akasha/internal/consent"
	"github.com/bukahou/akasha/internal/login"
	"github.com/bukahou/akasha/internal/op"
)

// loginLinks 与装配处相同: 登录页的地址由 login 包生成。
func loginLinks() op.LoginLinks {
	return op.LoginLinks{
		Resume:        func(next string) string { return login.PageURL(next, "") },
		InternalError: login.PageURL("", login.ReasonInternal),
	}
}

// consentLoginLinks 同上, 给同意页。
func consentLoginLinks() consent.LoginLinks {
	return consent.LoginLinks{
		Resume:        func(next string) string { return login.PageURL(next, "") },
		InternalError: login.PageURL("", login.ReasonInternal),
		Banned:        login.PageURL("", login.ReasonBanned),
	}
}
