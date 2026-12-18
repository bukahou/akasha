package conformance

import (
	"net/http"
	"testing"
)

// testDisabledUser 停用的账号 (Target.DisableUser): 账号不能用之后, 他已经拿到的授权不再换得到
// 东西 —— refresh 被拒 (invalid_grant, RFC 6749 §5.2), access_token 在 /userinfo 被拒
// (invalid_token, RFC 6750 §3.1); 新的授权在确认身份之后回投 access_denied (RFC 6749 §4.1.2.1),
// 而不是把人留在被测服务的页面上。
func (s *suite) testDisabledUser(t *testing.T) {
	if s.target.DisableUser == nil {
		t.Skip("宿主没有给 DisableUser")
	}
	login := s.target.Login
	user := s.newUser("disabled")
	ts, _ := s.loginAndExchange(t, login, fullScope, user)
	if !ts.hasRefresh {
		t.Fatal("装置不对: 申请了 offline_access 却没拿到 refresh")
	}
	// 对照: 停用之前都能用
	if r := s.userinfo(t, http.MethodGet, ts.AccessToken); r.status != http.StatusOK {
		t.Fatalf("对照: 停用之前 /userinfo 返回 %d", r.status)
	}
	rotated := mustLoginTokens(t, s.refresh(t, ts.RefreshToken, login, ""), "对照: 停用之前刷新")

	s.target.DisableUser(t, user)

	t.Run("refresh 被拒", func(t *testing.T) {
		mustTokenError(t, s.refresh(t, rotated.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant", "停用之后刷新")
	})
	t.Run("userinfo 被拒", func(t *testing.T) {
		mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, rotated.AccessToken), "停用之后用 access_token")
	})
	t.Run("新的授权回投 access_denied", func(t *testing.T) {
		req := s.loginRequest(t, login, "openid")
		l := s.authorize(t, s.newBrowser(t), req, user)
		s.mustCallbackError(t, l.callback, req, "access_denied")
	})
}
