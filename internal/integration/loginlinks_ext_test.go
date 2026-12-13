package integration_test

import (
	"testing"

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

// newOPHandler 构造协议端点; 没给登录页地址时用 loginLinks。
func newOPHandler(t testing.TB, d op.HandlerDeps) *op.Handler {
	t.Helper()
	if d.Login.Resume == nil && d.Login.InternalError == "" {
		d.Login = loginLinks()
	}
	h, err := op.NewHandler(d)
	if err != nil {
		t.Fatalf("构造协议端点失败: %v", err)
	}
	return h
}
