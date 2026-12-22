package conformance

import (
	"crypto/rsa"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// testDiscovery 两份发现文档 (OIDC Discovery 1.0 §3、RFC 8414 §2) 与公钥集 (RFC 7517)。
func (s *suite) testDiscovery(t *testing.T) {
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		t.Run(path, func(t *testing.T) {
			doc := s.fetchDiscovery(t, path)
			if doc["issuer"] != s.target.Issuer {
				t.Errorf("issuer = %v, 期望 %q", doc["issuer"], s.target.Issuer)
			}
			// 端点: 绝对地址、与 issuer 同源, 两份文档一致
			for field, want := range map[string]string{
				"authorization_endpoint": s.endpoints.authorize,
				"token_endpoint":         s.endpoints.token,
				"userinfo_endpoint":      s.endpoints.userinfo,
				"end_session_endpoint":   s.endpoints.endSession,
				"revocation_endpoint":    s.endpoints.revocation,
				"jwks_uri":               s.endpoints.jwks,
			} {
				got, _ := doc[field].(string)
				u, err := url.Parse(got)
				if err != nil || !u.IsAbs() || !sameOrigin(u, s.issuer) {
					t.Errorf("%s = %q, 期望与 issuer 同源的绝对地址", field, got)
				}
				if got != want {
					t.Errorf("%s = %q, 与 openid-configuration 里的 %q 不同", field, got, want)
				}
			}
			for field, want := range map[string][]string{
				"response_types_supported":                   {"code"},
				"grant_types_supported":                      {"authorization_code", "refresh_token"},
				"subject_types_supported":                    {"pairwise"},
				"id_token_signing_alg_values_supported":      {"RS256"},
				"code_challenge_methods_supported":           {"S256"},
				"token_endpoint_auth_methods_supported":      {"client_secret_basic", "client_secret_post", "none"},
				"revocation_endpoint_auth_methods_supported": {"client_secret_basic", "client_secret_post", "none"},
				"scopes_supported":                           {"openid", "email", "profile", "offline_access"},
				"prompt_values_supported":                    {"none", "consent"},
				"claims_supported": {"iss", "sub", "aud", "exp", "iat", "auth_time", "azp", "nonce",
					"email", "email_verified", "name", "picture"},
			} {
				got := stringList(doc[field])
				for _, w := range want {
					if !slices.Contains(got, w) {
						t.Errorf("%s = %v, 缺 %q", field, doc[field], w)
					}
				}
			}
			// 只做授权码 + PKCE (S256): 不声明 plain, 不声明隐式流程
			if slices.Contains(stringList(doc["code_challenge_methods_supported"]), "plain") {
				t.Error("code_challenge_methods_supported 声明了 plain")
			}
			if got := stringList(doc["response_types_supported"]); len(got) != 1 {
				t.Errorf("response_types_supported = %v, 期望只有 code", got)
			}
			for field, want := range map[string]any{
				"authorization_response_iss_parameter_supported": true,
				// 不支持请求对象; 不声明时 request_uri_parameter_supported 的缺省值是 true
				"request_parameter_supported":     false,
				"request_uri_parameter_supported": false,
			} {
				if doc[field] != want {
					t.Errorf("%s = %v, 期望 %v", field, doc[field], want)
				}
			}
			if got, want := doc["client_id_metadata_document_supported"] == true, s.target.MetadataClient != nil; got != want {
				t.Errorf("client_id_metadata_document_supported = %v, 期望 %v (与开没开按网址认一致)",
					doc["client_id_metadata_document_supported"], want)
			}
		})
	}

	t.Run("公钥集", func(t *testing.T) {
		s.keys.refresh(t)
		if len(s.keys.set.Keys) == 0 {
			t.Fatal("公钥集是空的")
		}
		kids := map[string]bool{}
		for i, k := range s.keys.set.Keys {
			raw := s.keys.raw[i]
			if k.KeyID == "" {
				t.Errorf("第 %d 把公钥没有 kid", i+1)
			}
			if kids[k.KeyID] {
				t.Errorf("kid %q 重复", k.KeyID)
			}
			kids[k.KeyID] = true
			pub, ok := k.Key.(*rsa.PublicKey)
			if !ok || raw["kty"] != "RSA" {
				t.Errorf("kid %q 不是 RSA 公钥 (kty = %v)", k.KeyID, raw["kty"])
				continue
			}
			if pub.N.BitLen() < 2048 {
				t.Errorf("kid %q 的模数只有 %d 位", k.KeyID, pub.N.BitLen())
			}
			if alg, ok := raw["alg"]; ok && alg != "RS256" {
				t.Errorf("kid %q 的 alg = %v", k.KeyID, alg)
			}
			if use, ok := raw["use"]; ok && use != "sig" {
				t.Errorf("kid %q 的 use = %v", k.KeyID, use)
			}
			for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
				if _, ok := raw[private]; ok {
					t.Errorf("kid %q 带了私钥成分 %s", k.KeyID, private)
				}
			}
		}
	})
}

// stringList JSON 里的字符串数组。
func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// testAuthorizeErrors 授权请求的错误: 客户端与回调都核实过的回投 (RFC 6749 §4.1.2.1, 带 state 与
// iss); 核实不了的只在本站显示 —— 跳过去就是开放重定向。
func (s *suite) testAuthorizeErrors(t *testing.T) {
	login := s.target.Login
	base := func(t *testing.T) authRequest { return s.loginRequest(t, login, "openid email") }

	t.Run("对照: 合法的请求送去确认身份", func(t *testing.T) {
		loc := MustLocation(t, s.startAuthorize(t, s.newBrowser(t), base(t)))
		if !sameOrigin(loc, s.issuer) {
			t.Fatalf("合法的授权请求跳到了 %s, 期望留在被测服务确认身份", loc)
		}
	})

	t.Run("在本站显示", func(t *testing.T) {
		cases := map[string]func(q url.Values){
			"未登记的客户端":         func(q url.Values) { q.Set("client_id", "conformance-unknown-"+s.runID) },
			"回调不在名单里":         func(q url.Values) { q.Set("redirect_uri", "https://unregistered.example.test/cb") },
			"回调属于另一个客户端":      func(q url.Values) { q.Set("redirect_uri", s.target.OtherLogin.RedirectURI) },
			"回调与登记的只差路径":      func(q url.Values) { q.Set("redirect_uri", strings.TrimSuffix(login.RedirectURI, "/")+"/x") },
			"缺 redirect_uri":  func(q url.Values) { q.Del("redirect_uri") },
			"缺 client_id":     func(q url.Values) { q.Del("client_id") },
			"redirect_uri 重复": func(q url.Values) { q.Add("redirect_uri", login.RedirectURI) },
			"client_id 重复":    func(q url.Values) { q.Add("client_id", login.ID) },
		}
		for name, mutate := range cases {
			t.Run(name, func(t *testing.T) {
				req := base(t)
				req.mutate = mutate
				resp := s.startAuthorize(t, s.newBrowser(t), req)
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("返回 %d, 期望 400", resp.StatusCode)
				}
				if loc := resp.Header.Get("Location"); loc != "" {
					t.Errorf("跳到了 %q —— 核实不了归属的地址一律不跳", loc)
				}
			})
		}
	})

	t.Run("回投给客户端", func(t *testing.T) {
		cases := []struct {
			name, want string
			mutate     func(q url.Values)
		}{
			{"缺 PKCE", "invalid_request", func(q url.Values) { q.Del("code_challenge") }},
			{"PKCE 方法是 plain", "invalid_request", func(q url.Values) { q.Set("code_challenge_method", "plain") }},
			{"code_challenge 不是 43 个字符", "invalid_request", func(q url.Values) { q.Set("code_challenge", q.Get("code_challenge")[:42]) }},
			{"response_type 不是 code", "unsupported_response_type", func(q url.Values) { q.Set("response_type", "token") }},
			{"缺 response_type", "invalid_request", func(q url.Values) { q.Del("response_type") }},
			{"response_mode 不是 query", "invalid_request", func(q url.Values) { q.Set("response_mode", "form_post") }},
			{"max_age 不是数", "invalid_request", func(q url.Values) { q.Set("max_age", "soon") }},
			{"id_token_hint 不是 id_token", "invalid_request", func(q url.Values) { q.Set("id_token_hint", "conformance-not-a-token") }},
			{"nonce 太长", "invalid_request", func(q url.Values) { q.Set("nonce", strings.Repeat("n", 256)) }},
			{"scope 不含 openid", "invalid_scope", func(q url.Values) { q.Set("scope", "email profile") }},
			{"state 重复", "invalid_request", func(q url.Values) { q.Add("state", "x") }},
			{"带请求对象 request", "request_not_supported", func(q url.Values) { q.Set("request", "eyJhbGciOiJub25lIn0.e30.") }},
			{"带 request_uri", "request_uri_not_supported", func(q url.Values) { q.Set("request_uri", "https://app.example.test/req") }},
			{"资源没登记", "invalid_target", func(q url.Values) { q.Set("resource", "https://unregistered.example.test/api") }},
			{"一次要两个资源", "invalid_target", func(q url.Values) {
				q["resource"] = []string{s.target.Resource.URI, "https://unregistered.example.test/api"}
			}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				req := base(t)
				req.mutate = c.mutate
				loc := MustLocation(t, s.startAuthorize(t, s.newBrowser(t), req))
				s.mustCallbackError(t, loc, req, c.want)
			})
		}
	})
}

// testAuthorizePOST 授权请求也收表单 POST (OIDC Core §3.1.2.1); 解不开的键值对不悄悄丢掉再继续。
func (s *suite) testAuthorizePOST(t *testing.T) {
	req := s.loginRequest(t, s.target.Login, "openid email")
	b, user := s.newBrowser(t), s.newUser("post")
	resp := b.PostForm(t, s.endpoints.authorize, req.query())
	if loc := MustLocation(t, resp); !sameOrigin(loc, s.issuer) {
		t.Fatalf("POST 的授权请求跳到了 %s", loc)
	}
	code := s.mustCode(t, s.settle(t, b, s.target.SignIn(t, b, resp, user), req.redirect()), req)
	mustTokens(t, s.exchange(t, code, req, authDefault), "POST 的授权请求换令牌")

	bad := b.Get(t, s.endpoints.authorize+"?"+req.query().Encode()+"&prompt=none;x")
	s.mustCallbackError(t, MustLocation(t, bad), req, "invalid_request")
}

// testIDTokenHint 应用经 id_token_hint 指定了是谁: 回来的是别人就不签 (OIDC Core §3.1.2.2)。
func (s *suite) testIDTokenHint(t *testing.T) {
	user, other := s.newUser("hint"), s.newUser("hint-other")
	ts, _ := s.loginAndExchange(t, s.target.Login, "openid", user)
	hinted := func(u TestUser) (landing, authRequest) {
		req := s.loginRequest(t, s.target.Login, "openid")
		req.mutate = func(q url.Values) { q.Set("id_token_hint", ts.IDToken) }
		return s.authorize(t, s.newBrowser(t), req, u), req
	}
	same, req := hinted(user)
	s.mustCode(t, same, req)
	switched, req := hinted(other)
	s.mustCallbackError(t, switched.callback, req, "login_required")
}

// testPromptNone prompt=none 要求不与用户交互; 不保留登录状态的服务永远满足不了, 按规范回投
// login_required (OIDC Core §3.1.2.6), 不显示登录页。
func (s *suite) testPromptNone(t *testing.T) {
	req := s.loginRequest(t, s.target.Login, "openid")
	req.prompt = "none"
	loc := MustLocation(t, s.startAuthorize(t, s.newBrowser(t), req))
	s.mustCallbackError(t, loc, req, "login_required")
}
