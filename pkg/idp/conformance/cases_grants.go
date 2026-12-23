package conformance

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// testUserinfo /userinfo (OIDC Core §5.3): GET 与 POST; 只认 typ 是 at+jwt、aud 是 issuer 的
// access_token (RFC 9068 §4); 字段按 scope 分发; 拒绝时 401 带 Bearer 的 WWW-Authenticate。
func (s *suite) testUserinfo(t *testing.T) {
	login := s.target.Login
	user := s.newUser("userinfo")
	ts, _ := s.loginAndExchange(t, login, fullScope, user)
	sub := s.verifyJWT(t, "id_token", ts.IDToken).str("sub")

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			r := s.userinfo(t, method, ts.AccessToken)
			if r.status != http.StatusOK {
				t.Fatalf("/userinfo 返回 %d: %s", r.status, snippet(r.raw))
			}
			want := map[string]any{"sub": sub, "email": user.Email, "email_verified": true, "name": user.Name, "picture": user.Picture}
			for k, v := range want {
				if r.fields[k] != v {
					t.Errorf("/userinfo 的 %s = %v, 期望 %v", k, describe(r.fields[k]), describe(v))
				}
			}
			mustOnlyClaims(t, "/userinfo", r.fields, userinfoFields)
			if cc := r.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
				t.Errorf("/userinfo 的 Cache-Control = %q, 期望 no-store", cc)
			}
			if s.target.InternalIDs != nil {
				mustNoInternalIDs(t, "/userinfo", r.fields, s.target.InternalIDs(t, user))
			}
		})
	}

	t.Run("只申请 openid 时只有 sub", func(t *testing.T) {
		narrow, _ := s.loginAndExchange(t, login, "openid", user)
		r := s.userinfo(t, http.MethodGet, narrow.AccessToken)
		if r.status != http.StatusOK || r.fields["sub"] != sub {
			t.Fatalf("/userinfo 返回 %d: %s", r.status, snippet(r.raw))
		}
		mustOnlyClaims(t, "只申请 openid 时的 /userinfo", r.fields, []string{"sub"})
	})

	t.Run("拒绝", func(t *testing.T) {
		mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, ""), "不带令牌")
		mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, ts.IDToken), "拿 id_token 当 access_token (typ 是 JWT, aud 是客户端)")
		mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, tamper(ts.AccessToken)), "签名被改过")
		mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, "conformance-not-a-token"), "不是 JWT")
		// 对照: 同一张 access_token 原样照常
		if r := s.userinfo(t, http.MethodGet, ts.AccessToken); r.status != http.StatusOK {
			t.Errorf("对照: 原样的 access_token 返回 %d", r.status)
		}
	})
}

// testRefresh 刷新 (RFC 6749 §6): 只在申请了 offline_access 时签发 (OIDC Core §11); 每次轮换;
// 用过的再出现算重放, 整组作废; 刷新签出的 id_token 沿用最初的身份与 auth_time (OIDC Core §12.2)。
func (s *suite) testRefresh(t *testing.T) {
	login := s.target.Login
	user := s.newUser("refresh")

	t.Run("没申请 offline_access 不签", func(t *testing.T) {
		ts, _ := s.loginAndExchange(t, login, "openid email profile", user)
		if ts.hasRefresh {
			t.Errorf("没申请 offline_access 却签了 refresh (%q)", ts.RefreshToken)
		}
	})

	t.Run("轮换与重放", func(t *testing.T) {
		first, _ := s.loginAndExchange(t, login, fullScope, user)
		firstID := s.verifyJWT(t, "id_token", first.IDToken)

		second := mustLoginTokens(t, s.refresh(t, first.RefreshToken, login, ""), "刷新")
		if second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
			t.Fatal("刷新后 refresh 没有换新")
		}
		secondID := s.verifyJWT(t, "id_token", second.IDToken)
		for _, name := range []string{"iss", "sub", "azp", "auth_time"} {
			if secondID.claims[name] != firstID.claims[name] {
				t.Errorf("刷新签出的 id_token 的 %s = %v, 期望沿用 %v", name, secondID.claims[name], firstID.claims[name])
			}
		}
		mustAudience(t, "刷新签出的 id_token", secondID, login.ID)
		// 刷新不是新的认证, 不带当初的 nonce
		mustNoClaims(t, "刷新签出的 id_token", secondID, "nonce")
		if s.verifyJWT(t, "access_token", second.AccessToken).str("jti") == s.verifyJWT(t, "access_token", first.AccessToken).str("jti") {
			t.Error("两张 access_token 的 jti 相同")
		}

		// 别的客户端拿来刷新: 被拒, 也不消费 (主人随后照常)
		mustTokenError(t, s.refresh(t, second.RefreshToken, s.target.OtherLogin, ""), http.StatusBadRequest, "invalid_grant",
			"别的客户端拿来刷新")
		third := mustLoginTokens(t, s.refresh(t, second.RefreshToken, login, ""), "主人接着刷新")

		// 用过的 second 再出现 → 重放: 被拒, 同一组里新的 third 也作废
		other, _ := s.loginAndExchange(t, login, fullScope, user)
		mustTokenError(t, s.refresh(t, second.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant", "用过的 refresh 再次出现")
		mustTokenError(t, s.refresh(t, third.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant", "同一组里轮换出的新 refresh")
		// 对照: 另一组不受牵连
		mustLoginTokens(t, s.refresh(t, other.RefreshToken, login, ""), "另一组的 refresh")
	})

	t.Run("只要一部分范围", func(t *testing.T) {
		ts, _ := s.loginAndExchange(t, login, fullScope, user)
		if !slices.Equal(scopeSet(ts.Scope), scopeSet(fullScope)) {
			t.Errorf("响应的 scope = %q, 期望 %q", ts.Scope, fullScope)
		}
		mustTokenError(t, s.refreshScoped(t, ts.RefreshToken, login, "conformance:admin"), http.StatusBadRequest, "invalid_scope", "一项授权过的都没有")
		// 没授权过的忽略, 与授权请求里认不得的范围一样
		narrow := mustTokens(t, s.refreshScoped(t, ts.RefreshToken, login, "openid email conformance:admin"), "只要一部分")
		at := s.verifyJWT(t, "access_token", narrow.AccessToken)
		if !slices.Equal(scopeSet(narrow.Scope), scopeSet("openid email")) || !slices.Equal(scopeSet(at.str("scope")), scopeSet("openid email")) {
			t.Errorf("响应的 scope = %q, 令牌的 = %q", narrow.Scope, at.str("scope"))
		}
		full := mustLoginTokens(t, s.refresh(t, narrow.RefreshToken, login, ""), "下一次不带范围")
		if !slices.Equal(scopeSet(full.Scope), scopeSet(fullScope)) {
			t.Errorf("之后续期的 scope = %q, 期望回到 %q", full.Scope, fullScope)
		}
	})

	t.Run("请求不合规", func(t *testing.T) {
		mustTokenError(t, s.post(t, s.endpoints.token, url.Values{"refresh_token": {"x"}}, login, authDefault),
			http.StatusBadRequest, "invalid_request", "缺 grant_type")
		mustTokenError(t, s.post(t, s.endpoints.token, url.Values{"grant_type": {"password"}}, login, authDefault),
			http.StatusBadRequest, "unsupported_grant_type", "不支持的 grant_type")
		mustTokenError(t, s.refresh(t, "conformance-not-a-refresh-token", login, ""), http.StatusBadRequest, "invalid_grant", "编造的 refresh")
	})
}

// testRevoke 客户端撤销 (RFC 7009): 撤销 refresh 之后刷新失败; 查不到的令牌照样 200 (§2.2);
// 不是发给自己的令牌拒绝 (§2.1)。撤销是客户端不再用这次授权, 不是重放: 别的授权不受牵连。
func (s *suite) testRevoke(t *testing.T) {
	login := s.target.Login
	user := s.newUser("revoke")
	ts, _ := s.loginAndExchange(t, login, fullScope, user)
	other, _ := s.loginAndExchange(t, login, fullScope, user)

	mustTokenError(t, s.revoke(t, ts.RefreshToken, login, authNone), http.StatusUnauthorized, "invalid_client", "撤销时不带认证")
	mustTokenError(t, s.revoke(t, ts.RefreshToken, s.target.OtherLogin, authDefault), http.StatusBadRequest, "unauthorized_client",
		"撤销别的客户端的令牌")
	// 上面两次都没动它: 照常刷新
	rotated := mustLoginTokens(t, s.refresh(t, ts.RefreshToken, login, ""), "撤销请求被拒之后刷新")

	r := s.revoke(t, rotated.RefreshToken, login, authDefault)
	if r.status != http.StatusOK {
		t.Fatalf("撤销返回 %d: %s", r.status, snippet(r.raw))
	}
	if cc := r.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("撤销响应的 Cache-Control = %q, 期望 no-store", cc)
	}
	mustTokenError(t, s.refresh(t, rotated.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant", "撤销之后刷新")
	// 再出示一次: 仍是同样的拒绝
	mustTokenError(t, s.refresh(t, rotated.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant", "撤销之后再刷新")
	// 别的授权不受牵连 (同一个人、同一个客户端)
	mustLoginTokens(t, s.refresh(t, other.RefreshToken, login, ""), "另一组的 refresh")

	for name, token := range map[string]string{
		"再撤销一次": rotated.RefreshToken, "查不到的串": "conformance-not-a-token",
	} {
		if r := s.revoke(t, token, login, authDefault); r.status != http.StatusOK {
			t.Errorf("撤销%s 返回 %d, 期望 200 (RFC 7009 §2.2)", name, r.status)
		}
	}
	// 访问令牌收不回: 对主人照实说, 别的客户端拿来时什么都不说
	mustTokenError(t, s.revoke(t, other.AccessToken, login, authDefault), http.StatusBadRequest, "unsupported_token_type", "撤销自己的 access_token")
	if r := s.revoke(t, other.AccessToken, s.target.OtherLogin, authDefault); r.status != http.StatusOK {
		t.Errorf("撤销别的客户端的 access_token 返回 %d, 期望 200", r.status)
	}
}

// testLogout RP 发起的登出 (OIDC RP-Initiated Logout 1.0): 登出回跳地址在客户端的名单里才跳, 带回
// state; 不在名单里、认不出客户端、client_id 与 id_token_hint 对不上的, 只显示已登出页。
func (s *suite) testLogout(t *testing.T) {
	login := s.target.Login
	if login.PostLogoutRedirectURI == "" {
		t.Skip("Target.Login.PostLogoutRedirectURI 为空")
	}
	user := s.newUser("logout")
	ts, _ := s.loginAndExchange(t, login, "openid", user)
	otherTS, _ := s.loginAndExchange(t, s.target.OtherLogin, "openid", user)
	logout := func(t *testing.T, method string, q url.Values) *http.Response {
		t.Helper()
		b := s.newBrowser(t)
		if method == http.MethodPost {
			return b.PostForm(t, s.endpoints.endSession, q)
		}
		u, err := url.Parse(s.endpoints.endSession)
		if err != nil {
			t.Fatal(err)
		}
		u.RawQuery = q.Encode()
		return b.Get(t, u.String())
	}

	redirects := map[string]url.Values{
		"client_id":     {"client_id": {login.ID}},
		"id_token_hint": {"id_token_hint": {ts.IDToken}},
		"两者一致":          {"client_id": {login.ID}, "id_token_hint": {ts.IDToken}},
	}
	for name, q := range redirects {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run("回跳/"+name+"/"+method, func(t *testing.T) {
				q := cloneValues(q)
				q.Set("post_logout_redirect_uri", login.PostLogoutRedirectURI)
				q.Set("state", "conformance-logout-state")
				loc := MustLocation(t, logout(t, method, q))
				if !sameEndpoint(loc, login.PostLogoutRedirectURI) {
					t.Errorf("跳到了 %s, 期望 %s", loc, login.PostLogoutRedirectURI)
				}
				if loc.Query().Get("state") != "conformance-logout-state" {
					t.Errorf("state = %q, 期望原样带回", loc.Query().Get("state"))
				}
			})
		}
	}

	stays := map[string]url.Values{
		"地址不在名单里":              {"client_id": {login.ID}, "post_logout_redirect_uri": {"https://unregistered.example.test/bye"}},
		"未登记的客户端":              {"client_id": {"conformance-unknown-" + s.runID}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"client_id 与 hint 对不上": {"client_id": {s.target.OtherLogin.ID}, "id_token_hint": {ts.IDToken}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"hint 是别的客户端的":         {"id_token_hint": {otherTS.IDToken}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"hint 是 access_token":  {"id_token_hint": {ts.AccessToken}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"hint 签名被改过":           {"id_token_hint": {tamper(ts.IDToken)}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"认不出客户端":               {"post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"post_logout 重复":       {"client_id": {login.ID}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI, login.PostLogoutRedirectURI}},
		"不带回跳地址":               {"client_id": {login.ID}},
	}
	for name, q := range stays {
		t.Run("不跳/"+name, func(t *testing.T) {
			resp := logout(t, http.MethodGet, q)
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
				t.Errorf("返回 %d (Location %q), 期望 200 显示已登出页、不跳", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}
}

// testSubjects pairwise (OIDC Core §8): 同一个人在不同 sector 的客户端拿到的 sub 不同, 同一个客户端
// 每次相同; 不同的人 sub 不同。
func (s *suite) testSubjects(t *testing.T) {
	login, other := s.target.Login, s.target.OtherLogin
	alice, bob := s.newUser("alice"), s.newUser("bob")
	sub := func(c ClientFixture, u TestUser) string {
		ts, _ := s.loginAndExchange(t, c, "openid", u)
		return s.verifyJWT(t, "id_token", ts.IDToken).str("sub")
	}
	aliceLogin := sub(login, alice)
	if again := sub(login, alice); again != aliceLogin {
		t.Errorf("同一个人两次登录同一个客户端, sub 不同: %q 与 %q", aliceLogin, again)
	}
	aliceOther := sub(other, alice)
	if aliceOther == aliceLogin {
		t.Error("同一个人在两个 sector 的客户端拿到了相同的 sub —— 两个应用一比对就认出是同一个人")
	}
	if bobLogin := sub(login, bob); bobLogin == aliceLogin || bobLogin == aliceOther {
		t.Error("两个人拿到了相同的 sub")
	}
}
