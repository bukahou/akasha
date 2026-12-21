package conformance

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// fullScope 普通登录申请全部身份范围, 并申请 refresh。
const fullScope = "openid email profile offline_access"

// testCodeFlow 授权码 + PKCE (RFC 6749 §4.1、RFC 7636): 核对不通过不消费授权码; 授权码只能用一次,
// 第二次出现时由它签出的 refresh 一并作废 (RFC 6749 §4.1.2)。
func (s *suite) testCodeFlow(t *testing.T) {
	login := s.target.Login
	user := s.newUser("code")
	req := s.loginRequest(t, login, fullScope)
	code := s.loginCode(t, s.newBrowser(t), req, user)

	// 每一项核对不通过都不烧掉授权码: 最后带对参数的兑换照常成功
	wrongVerifier := pkceFor(strings.Repeat("w", 43))
	mustTokenError(t, s.exchangeAs(t, code, req, login, authDefault, func(f url.Values) {
		f.Set("code_verifier", wrongVerifier.verifier)
	}), http.StatusBadRequest, "invalid_grant", "PKCE verifier 对不上")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authDefault, func(f url.Values) {
		f.Set("code_verifier", strings.Repeat("v", 42))
	}), http.StatusBadRequest, "invalid_request", "verifier 只有 42 个字符 (RFC 7636 §4.1)")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authDefault, func(f url.Values) {
		f.Set("redirect_uri", "https://unregistered.example.test/cb")
	}), http.StatusBadRequest, "invalid_grant", "redirect_uri 与授权请求的不同")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authDefault, func(f url.Values) {
		f.Del("redirect_uri")
	}), http.StatusBadRequest, "invalid_request", "兑换时不带 redirect_uri")
	mustTokenError(t, s.exchangeAs(t, code, req, s.target.OtherLogin, authDefault, nil),
		http.StatusBadRequest, "invalid_grant", "别的客户端来兑换")

	first := mustLoginTokens(t, s.exchange(t, code, req, authDefault), "带对参数兑换")
	if !first.hasRefresh || first.RefreshToken == "" {
		t.Fatal("申请了 offline_access 却没签 refresh")
	}

	// 重放: 第二次兑换被拒, 第一次换出的 refresh 一并作废
	other, _ := s.loginAndExchange(t, login, fullScope, user)
	mustTokenError(t, s.exchange(t, code, req, authDefault), http.StatusBadRequest, "invalid_grant", "授权码第二次兑换")
	mustTokenError(t, s.refresh(t, first.RefreshToken, login, ""), http.StatusBadRequest, "invalid_grant",
		"重放的授权码第一次换出的 refresh")
	// 对照: 另一次登录换出的 refresh 不受牵连
	mustLoginTokens(t, s.refresh(t, other.RefreshToken, login, ""), "另一次登录的 refresh")

	// 编造的授权码
	mustTokenError(t, s.exchangeAs(t, "conformance-not-a-code", req, login, authDefault, nil),
		http.StatusBadRequest, "invalid_grant", "编造的授权码")
}

// testClientAuth 换令牌时的客户端认证 (RFC 6749 §2.3.1): Basic (凭证先按表单编码) 与表单两种;
// 两种并用拒绝 (§2.3); 认证失败 401 并带 WWW-Authenticate (§5.2)。认证失败不消费授权码。
func (s *suite) testClientAuth(t *testing.T) {
	login := s.target.Login
	user := s.newUser("client-auth")
	wrong := login
	wrong.Secret = login.Secret + "-wrong"
	unknown := ClientFixture{ID: "conformance-unknown-" + s.runID, Secret: login.Secret}

	req := s.loginRequest(t, login, "openid")
	code := s.loginCode(t, s.newBrowser(t), req, user)
	mustTokenError(t, s.exchangeAs(t, code, req, wrong, authBasic, nil), http.StatusUnauthorized, "invalid_client", "Basic, 密钥不对")
	mustTokenError(t, s.exchangeAs(t, code, req, wrong, authPost, nil), http.StatusUnauthorized, "invalid_client", "表单, 密钥不对")
	mustTokenError(t, s.exchangeAs(t, code, req, unknown, authBasic, nil), http.StatusUnauthorized, "invalid_client", "未登记的客户端")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authIDOnly, nil), http.StatusUnauthorized, "invalid_client",
		"机密客户端只带 client_id")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authNone, nil), http.StatusUnauthorized, "invalid_client", "什么都不带")
	mustTokenError(t, s.exchangeAs(t, code, req, login, authBoth, nil), http.StatusBadRequest, "invalid_request",
		"Basic 与表单里的 client_secret 并用")
	// 上面几次都没消费授权码: 表单认证照常兑换
	mustLoginTokens(t, s.exchange(t, code, req, authPost), "表单认证 (client_secret_post)")

	req = s.loginRequest(t, login, "openid")
	code = s.loginCode(t, s.newBrowser(t), req, user)
	mustLoginTokens(t, s.exchange(t, code, req, authBasic), "Basic 认证 (client_secret_basic)")
}

// testTokenContent id_token (OIDC Core §2、§5.4) 与 access_token (RFC 9068 §2) 的内容。
func (s *suite) testTokenContent(t *testing.T) {
	login := s.target.Login
	user := s.newUser("claims")
	req := s.loginRequest(t, login, fullScope)
	// auth_time 以秒计, 留出截断与时钟的余量
	before := time.Now().Add(-2 * time.Second).Unix()
	code := s.loginCode(t, s.newBrowser(t), req, user)
	ts := mustLoginTokens(t, s.exchange(t, code, req, authDefault), "兑换")
	id := s.verifyJWT(t, "id_token", ts.IDToken)
	at := s.verifyJWT(t, "access_token", ts.AccessToken)

	t.Run("id_token", func(t *testing.T) {
		mustTyp(t, "id_token", id, "JWT")
		mustClaim(t, "id_token", id, "iss", s.target.Issuer)
		mustAudience(t, "id_token", id, login.ID)
		mustClaim(t, "id_token", id, "azp", login.ID)
		mustClaim(t, "id_token", id, "nonce", req.nonce)
		mustClaim(t, "id_token", id, "at_hash", atHash(ts.AccessToken))
		mustClaim(t, "id_token", id, "email", user.Email)
		mustClaim(t, "id_token", id, "email_verified", true)
		mustClaim(t, "id_token", id, "name", user.Name)
		mustClaim(t, "id_token", id, "picture", user.Picture)
		// 用户名全库唯一, 应用之间凭它就能认出同一个人
		mustNoClaims(t, "id_token", id, "preferred_username")
		mustOnlyClaims(t, "id_token", id.claims, idTokenClaims)
		if id.str("sub") == "" {
			t.Error("id_token 没有 sub")
		}
		iat, _ := id.num("iat")
		exp, _ := id.num("exp")
		if exp <= iat {
			t.Errorf("id_token 的 exp = %d 不晚于 iat = %d", exp, iat)
		}
		authTime, ok := id.num("auth_time")
		if !ok {
			t.Fatalf("id_token 没有 auth_time (或不是整数): %v", id.claims["auth_time"])
		}
		if authTime < before || authTime > iat+1 {
			t.Errorf("auth_time = %d, 期望在这次登录前后 (登录前 %d, iat %d)", authTime, before, iat)
		}
		s.mustAMR(t, "id_token", id)
	})

	t.Run("access_token", func(t *testing.T) {
		mustTyp(t, "access_token", at, "at+jwt")
		mustClaim(t, "access_token", at, "iss", s.target.Issuer)
		// 登录时被测服务自己是资源服务器 (/userinfo), aud = issuer
		mustAudience(t, "access_token", at, s.target.Issuer)
		mustClaim(t, "access_token", at, "azp", login.ID)
		mustClaim(t, "access_token", at, "client_id", login.ID)
		mustClaim(t, "access_token", at, "sub", id.str("sub"))
		if at.str("jti") == "" {
			t.Error("access_token 没有 jti")
		}
		if got := scopeSet(at.str("scope")); !slices.Equal(got, scopeSet(fullScope)) {
			t.Errorf("access_token 的 scope = %q, 期望 %q", at.str("scope"), fullScope)
		}
		// 用户资料只走 id_token 与 /userinfo
		mustNoClaims(t, "access_token", at, profileClaims...)
		mustOnlyClaims(t, "access_token", at.claims, accessTokenClaims)
		iat, _ := at.num("iat")
		exp, _ := at.num("exp")
		if d := exp - iat; d < ts.ExpiresIn-2 || d > ts.ExpiresIn+2 {
			t.Errorf("access_token 的 exp - iat = %d 秒, 与响应的 expires_in = %d 对不上", d, ts.ExpiresIn)
		}
	})

	t.Run("按 scope 分发资料", func(t *testing.T) {
		for scope, want := range map[string][]string{
			"openid":         nil,
			"openid email":   {"email", "email_verified"},
			"openid profile": {"name", "picture"},
		} {
			got, _ := s.loginAndExchange(t, login, scope, user)
			claims := s.verifyJWT(t, "id_token", got.IDToken)
			for _, name := range profileClaims {
				_, has := claims.claims[name]
				if has != slices.Contains(want, name) {
					t.Errorf("scope=%q: id_token 带不带 %s = %v, 期望 %v", scope, name, has, slices.Contains(want, name))
				}
			}
		}
	})

	t.Run("sub 不是上游编号", func(t *testing.T) {
		if sub := id.str("sub"); sub == user.Key || strings.Contains(sub, user.Key) {
			t.Errorf("sub = %q 就是测试用户的 Key", sub)
		}
	})

	t.Run("不含内部编号", func(t *testing.T) {
		if s.target.InternalIDs == nil {
			t.Skip("Target.InternalIDs 为 nil")
		}
		ids := s.target.InternalIDs(t, user)
		if len(ids) == 0 {
			t.Fatal("InternalIDs 没给任何值")
		}
		mustNoInternalIDs(t, "id_token", id.claims, ids)
		mustNoInternalIDs(t, "access_token", at.claims, ids)
		mustNoInternalIDs(t, "id_token 头部", id.header, ids)
	})
}

// mustAMR id_token 的 amr 与宿主声明的 (Target.AMR) 相同; 没声明时不得有 amr。
func (s *suite) mustAMR(t *testing.T, what string, id verified) {
	t.Helper()
	got, present := id.claims["amr"]
	if s.target.AMR == nil {
		if present {
			t.Errorf("%s 带了 amr = %v, 期望没有 (宿主没给认证方式)", what, got)
		}
		return
	}
	if !slices.Equal(stringList(got), s.target.AMR) {
		t.Errorf("%s 的 amr = %v, 期望 %v", what, got, s.target.AMR)
	}
}
