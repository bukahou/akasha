package conformance

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// testConsent 同意: 没标免同意的客户端首次要问, 同意过不再问 (回调固定在 https 时), prompt=consent
// 再问 (OIDC Core §3.1.2.1); 用户拒绝时回投 access_denied。标了免同意的客户端登录不问, 但申请别的
// 应用 (sector) 的资源照样问。
func (s *suite) testConsent(t *testing.T) {
	third := s.target.ThirdParty

	t.Run("首次问, 同意过不再问, prompt=consent 再问", func(t *testing.T) {
		user := s.newUser("consent")
		req := s.loginRequest(t, third, "openid email")
		b := s.newBrowser(t)
		page := mustConsentPage(t, s.authorize(t, b, req, user), "首次授权")
		code := s.mustCode(t, s.consent(t, b, page, true, req.redirect()), req)
		mustLoginTokens(t, s.exchange(t, code, req, authDefault), "同意之后换令牌")

		// 同一个人、同一个客户端、同样的范围: 不再问 (换一个浏览器: 记住的是同意, 不是浏览器)
		again := s.loginRequest(t, third, "openid email")
		s.loginCode(t, s.newBrowser(t), again, user)

		forced := s.loginRequest(t, third, "openid email")
		forced.prompt = "consent"
		b = s.newBrowser(t)
		page = mustConsentPage(t, s.authorize(t, b, forced, user), "prompt=consent")
		s.mustCode(t, s.consent(t, b, page, true, forced.redirect()), forced)
	})

	t.Run("拒绝时回投 access_denied", func(t *testing.T) {
		user := s.newUser("deny")
		req := s.loginRequest(t, third, "openid")
		b := s.newBrowser(t)
		page := mustConsentPage(t, s.authorize(t, b, req, user), "首次授权")
		l := s.consent(t, b, page, false, req.redirect())
		s.mustCallbackError(t, l.callback, req, "access_denied")
		// 拒绝没有被记成同意: 下一次照样问
		next := s.loginRequest(t, third, "openid")
		mustConsentPage(t, s.authorize(t, s.newBrowser(t), next, user), "拒绝之后再授权")
	})

	t.Run("用户撤销之后: refresh 作废, 再授权要再问", func(t *testing.T) {
		if s.target.RevokeConsent == nil {
			t.Skip("Target.RevokeConsent 为 nil")
		}
		user := s.newUser("revoke-consent")
		req := s.loginRequest(t, third, fullScope)
		b := s.newBrowser(t)
		page := mustConsentPage(t, s.authorize(t, b, req, user), "首次授权")
		code := s.mustCode(t, s.consent(t, b, page, true, req.redirect()), req)
		ts := mustLoginTokens(t, s.exchange(t, code, req, authDefault), "同意之后换令牌")
		// 同一个人给别的客户端的授权
		other, _ := s.loginAndExchange(t, s.target.Login, fullScope, user)

		s.target.RevokeConsent(t, s.newBrowser(t), user, third.ID, "")
		mustTokenError(t, s.refresh(t, ts.RefreshToken, third, ""), http.StatusBadRequest, "invalid_grant", "用户撤销之后刷新")
		mustLoginTokens(t, s.refresh(t, other.RefreshToken, s.target.Login, ""), "别的客户端的授权")
		mustConsentPage(t, s.authorize(t, s.newBrowser(t), s.loginRequest(t, third, fullScope), user), "撤销之后再授权")

		// 给资源的授权同样可以撤销
		res := s.resourceRequest(t, s.target.Public)
		b = s.newBrowser(t)
		page = mustConsentPage(t, s.authorize(t, b, res, user), "公开客户端申请资源")
		code = s.mustCode(t, s.consent(t, b, page, true, res.redirect()), res)
		resTS := mustTokens(t, s.exchange(t, code, res, authDefault), "资源的授权换令牌")
		s.target.RevokeConsent(t, s.newBrowser(t), user, s.target.Public.ID, s.target.Resource.URI)
		mustTokenError(t, s.refresh(t, resTS.RefreshToken, s.target.Public, s.target.Resource.URI),
			http.StatusBadRequest, "invalid_grant", "用户撤销资源的授权之后刷新")
	})

	t.Run("免同意的客户端", func(t *testing.T) {
		user := s.newUser("skip-consent")
		// 登录: 不问
		s.loginCode(t, s.newBrowser(t), s.loginRequest(t, s.target.Login, "openid"), user)
		// 申请自己 sector 的资源: 不问
		own := s.resourceRequest(t, s.target.Login)
		s.loginCode(t, s.newBrowser(t), own, user)
		// 申请别的应用的资源 (sector 是 Login): 要问
		foreign := s.resourceRequest(t, s.target.OtherLogin)
		b := s.newBrowser(t)
		page := mustConsentPage(t, s.authorize(t, b, foreign, user), "免同意的客户端申请别的应用的资源")
		s.mustCode(t, s.consent(t, b, page, true, foreign.redirect()), foreign)
	})
}

// testResource 资源令牌 (RFC 8707、RFC 9068): 公开客户端带 resource 授权; 访问令牌的 aud 是资源地址,
// sub 按资源的 sector 算 (与同一个人登录那个 sector 的客户端拿到的相同); 不签 id_token; /userinfo
// 不认它; 一律签 refresh。换令牌与刷新时的 resource 必须与授权时一致。
func (s *suite) testResource(t *testing.T) {
	public, res := s.target.Public, s.target.Resource
	user := s.newUser("resource")
	sectorSub := s.loginSub(t, s.target.Login, user)

	req := s.resourceRequest(t, public)
	b := s.newBrowser(t)
	// 回调到本机的公开客户端: 要问 (没标免同意)
	page := mustConsentPage(t, s.authorize(t, b, req, user), "公开客户端申请资源")
	code := s.mustCode(t, s.consent(t, b, page, true, req.redirect()), req)

	// 换令牌时不带 resource: 与授权时不一致, 被拒且不消费授权码
	mustTokenError(t, s.exchangeAs(t, code, req, public, authDefault, func(f url.Values) { f.Del("resource") }),
		http.StatusBadRequest, "invalid_target", "换令牌时不带 resource")
	r := s.exchange(t, code, req, authDefault)
	ts := mustTokens(t, r, "公开客户端带 resource 换令牌")
	if _, has := r.fields["id_token"]; has {
		t.Error("给资源的授权签了 id_token")
	}
	if !ts.hasRefresh || ts.RefreshToken == "" {
		t.Error("给资源的授权没签 refresh (不要求 offline_access)")
	}
	if !slices.Equal(scopeSet(ts.Scope), scopeSet(res.Scope)) {
		t.Errorf("响应的 scope = %q, 期望 %q", ts.Scope, res.Scope)
	}
	if want := int64(res.AccessTokenTTL.Seconds()); ts.ExpiresIn != want {
		t.Errorf("expires_in = %d, 期望资源登记的 %d", ts.ExpiresIn, want)
	}
	s.mustResourceToken(t, "资源的 access_token", ts.AccessToken, public.ID, sectorSub)

	// /userinfo 只认 aud 是 issuer 的: 给资源的不认
	mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, ts.AccessToken), "拿给资源的令牌调 /userinfo")

	// 刷新: 带不带 resource 都换出新的一套, aud 与 sub 不变 (没带就是授权时的那一个: 有的客户端刷新时不带)
	unnamed := mustTokens(t, s.refresh(t, ts.RefreshToken, public, ""), "不带 resource 刷新")
	s.mustResourceToken(t, "不带 resource 刷新签出的 access_token", unnamed.AccessToken, public.ID, sectorSub)
	r = s.refresh(t, unnamed.RefreshToken, public, res.URI)
	refreshed := mustTokens(t, r, "带 resource 刷新")
	if _, has := r.fields["id_token"]; has {
		t.Error("刷新给资源的授权签了 id_token")
	}
	if refreshed.RefreshToken == "" || refreshed.RefreshToken == ts.RefreshToken {
		t.Error("刷新后 refresh 没有换新")
	}
	s.mustResourceToken(t, "刷新签出的 access_token", refreshed.AccessToken, public.ID, sectorSub)

	// 回调到本机: 同意过也再问 (证明不了接收方就是这个客户端, RFC 8252 §8.6)
	mustConsentPage(t, s.authorize(t, s.newBrowser(t), s.resourceRequest(t, public), user), "回调到本机的第二次授权")

	// 登录客户端申请自己 sector 的资源: 令牌的 client_id 与 sub 都与它登录时拿到的相同, 只有 aud
	// 不同 —— /userinfo 仍然不认 (只认 aud 是 issuer 的)
	own := s.resourceRequest(t, s.target.Login)
	ownCode := s.loginCode(t, s.newBrowser(t), own, user)
	ownTS := mustTokens(t, s.exchange(t, ownCode, own, authDefault), "登录客户端换自己 sector 的资源令牌")
	s.mustResourceToken(t, "登录客户端自己 sector 的资源令牌", ownTS.AccessToken, s.target.Login.ID, sectorSub)
	mustUnauthorizedBearer(t, s.userinfo(t, http.MethodGet, ownTS.AccessToken), "拿登录客户端自己 sector 的资源令牌调 /userinfo")
}

// mustResourceToken 资源服务器的视角: 只用公钥集离线验, 再核对 RFC 9068 §2.2 的各项。
func (s *suite) mustResourceToken(t *testing.T, what, raw, clientID, sectorSub string) verified {
	t.Helper()
	res := s.target.Resource
	at := s.verifyJWT(t, what, raw)
	mustTyp(t, what, at, "at+jwt")
	mustClaim(t, what, at, "iss", s.target.Issuer)
	mustAudience(t, what, at, res.URI)
	mustClaim(t, what, at, "client_id", clientID)
	mustClaim(t, what, at, "azp", clientID)
	if at.str("sub") != sectorSub {
		t.Errorf("%s 的 sub 不是这个人登录资源所属应用时拿到的那个", what)
	}
	if !slices.Equal(scopeSet(at.str("scope")), scopeSet(res.Scope)) {
		t.Errorf("%s 的 scope = %q, 期望 %q", what, at.str("scope"), res.Scope)
	}
	if at.str("jti") == "" {
		t.Errorf("%s 没有 jti", what)
	}
	mustNoClaims(t, what, at, profileClaims...)
	mustOnlyClaims(t, what, at.claims, accessTokenClaims)
	iat, _ := at.num("iat")
	exp, _ := at.num("exp")
	if want := int64(res.AccessTokenTTL.Seconds()); exp-iat < want-2 || exp-iat > want+2 {
		t.Errorf("%s 的时长 exp - iat = %d 秒, 期望资源登记的 %d", what, exp-iat, want)
	}
	return at
}

// loginSub user 登录 c 时拿到的 sub。
func (s *suite) loginSub(t *testing.T, c ClientFixture, user TestUser) string {
	t.Helper()
	ts, _ := s.loginAndExchange(t, c, "openid", user)
	return s.verifyJWT(t, "id_token", ts.IDToken).str("sub")
}

// testMetadataClient 按网址认的客户端 (Client ID Metadata Document): 可信前缀内的能认, 前缀外的
// 与未登记的一样在本站显示错误; 只能来要给资源的授权; 是公开客户端; 从不免同意。
func (s *suite) testMetadataClient(t *testing.T) {
	m := s.target.MetadataClient
	if m == nil {
		t.Skip("Target.MetadataClient 为 nil")
	}
	client := ClientFixture{ID: m.ClientID, RedirectURI: m.RedirectURI}
	user := s.newUser("metadata")
	sectorSub := s.loginSub(t, s.target.Login, user)

	t.Run("授权、换令牌、刷新", func(t *testing.T) {
		req := s.resourceRequest(t, client)
		b := s.newBrowser(t)
		page := mustConsentPage(t, s.authorize(t, b, req, user), "按网址认的客户端首次授权")
		code := s.mustCode(t, s.consent(t, b, page, true, req.redirect()), req)
		r := s.exchange(t, code, req, authDefault)
		ts := mustTokens(t, r, "按网址认的客户端换令牌")
		if _, has := r.fields["id_token"]; has {
			t.Error("给按网址认的客户端签了 id_token")
		}
		s.mustResourceToken(t, "按网址认的客户端的 access_token", ts.AccessToken, m.ClientID, sectorSub)
		refreshed := mustTokens(t, s.refresh(t, ts.RefreshToken, client, s.target.Resource.URI), "按网址认的客户端刷新")
		s.mustResourceToken(t, "刷新签出的 access_token", refreshed.AccessToken, m.ClientID, sectorSub)
		// 公开客户端: 带了 secret 就不认
		withSecret := client
		withSecret.Secret = "conformance-not-a-secret"
		mustTokenError(t, s.refresh(t, refreshed.RefreshToken, withSecret, s.target.Resource.URI),
			http.StatusUnauthorized, "invalid_client", "按网址认的客户端带了 client_secret")
	})

	t.Run("不带资源的普通登录: 回投 invalid_request", func(t *testing.T) {
		req := s.loginRequest(t, client, "openid")
		loc := MustLocation(t, s.startAuthorize(t, s.newBrowser(t), req))
		s.mustCallbackError(t, loc, req, "invalid_request")
	})

	t.Run("在本站显示", func(t *testing.T) {
		for name, mutate := range map[string]func(q url.Values){
			"前缀外的网址":    func(q url.Values) { q.Set("client_id", m.UntrustedClientID) },
			"回调不在说明文档里": func(q url.Values) { q.Set("redirect_uri", "https://unregistered.example.test/cb") },
		} {
			t.Run(name, func(t *testing.T) {
				req := s.resourceRequest(t, client)
				req.mutate = mutate
				resp := s.startAuthorize(t, s.newBrowser(t), req)
				if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
					t.Errorf("返回 %d (Location %q), 期望 400 且不跳", resp.StatusCode, resp.Header.Get("Location"))
				}
			})
		}
		// 前缀外的网址在后信道同样认不出
		untrusted := ClientFixture{ID: m.UntrustedClientID}
		mustTokenError(t, s.refresh(t, "conformance-not-a-refresh-token", untrusted, s.target.Resource.URI),
			http.StatusUnauthorized, "invalid_client", "前缀外的网址来换令牌")
	})
}
