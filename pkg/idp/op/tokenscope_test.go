package op

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// responseScope /token 响应里的 scope 字段; 没有这个字段就失败 (空串也要写出来)。
func responseScope(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Scope *string `json:"scope"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
		t.Fatalf("/token 返回 %d %s", w.Code, w.Body)
	}
	if body.Scope == nil {
		t.Fatalf("/token 的响应没有 scope: %s", w.Body)
	}
	return *body.Scope
}

// RFC 6749 §5.1: 实际给的范围与请求的不同时要告诉客户端; 这里一律写。
func TestToken_登录的响应带实际给的范围(t *testing.T) {
	f := newFlowFixture(t)
	for requested, want := range map[string]string{
		"":                                      "openid email profile",
		"openid":                                "openid",
		"profile  openid offline_access":        "profile openid offline_access",
		"openid example:admin email address":    "openid email", // 认不得的忽略, 也不写进令牌
		"openid openid email":                   "openid email",
		"openid email profile offline_access x": flowScope,
	} {
		q := authorizeQuery(appA, appA.redirect(), verifierA)
		q.Del("scope")
		if requested != "" {
			q.Set("scope", requested)
		}
		w := f.token(exchangeForm(f.login(t, q, f.user.ID), verifierA, appA.redirect()), &appA)
		if got := responseScope(t, w); got != want {
			t.Errorf("要 %q: 响应的 scope = %q, 期望 %q", requested, got, want)
		}
		var ts TokenSet
		if err := json.Unmarshal(w.Body.Bytes(), &ts); err != nil {
			t.Fatal(err)
		}
		if got := verifiedClaims(t, ts.AccessToken)["scope"]; got != want {
			t.Errorf("要 %q: 访问令牌的 scope = %v, 期望 %q", requested, got, want)
		}
	}
}

// RFC 6749 §6: 续期可以要更小的范围, 只影响这次的令牌; 不会给更大的: 没授权过的忽略, 一项授权过的都没有才拒绝。
// 续期令牌仍记着原来的全部。
func testRefreshScope(t *testing.T, grace time.Duration) {
	f := newFlowFixture(t)
	if grace > 0 {
		f.withReuse(t, grace)
	}
	ts := f.loginAndExchange(t, appA, f.user.ID)
	narrow := refreshForm(ts.RefreshToken)
	narrow.Set("scope", "email openid example:admin openid")
	foreign := refreshForm(ts.RefreshToken)
	foreign.Set("scope", "example:admin address")

	mustTokenError(t, f.token(foreign, &appA), http.StatusBadRequest, ErrCodeInvalidScope, "一项授权过的都没有")
	w := f.token(narrow, &appA) // 上面那次没有用掉它
	if got := responseScope(t, w); got != "email openid" {
		t.Errorf("响应的 scope = %q", got)
	}
	second := mustTokenSet(t, w)
	if got := verifiedClaims(t, second.AccessToken)["scope"]; got != "email openid" {
		t.Errorf("访问令牌的 scope = %v", got)
	}
	if id := verifiedClaims(t, second.IDToken); id["email"] == nil || id["name"] != nil {
		t.Errorf("id_token 与访问令牌的范围不一致: %v", id)
	}
	if grace > 0 {
		// 宽限内同一张再来: 照样按这次要的给, 照样不给没授权过的 (也不当成重放)
		mustTokenError(t, f.token(foreign, &appA), http.StatusBadRequest, ErrCodeInvalidScope, "宽限内一项授权过的都没有")
		again := f.token(narrow, &appA)
		if got := responseScope(t, again); got != "email openid" || mustTokenSet(t, again).RefreshToken != second.RefreshToken {
			t.Errorf("宽限内再来: scope = %q", got)
		}
	}
	// 下一次不带 scope: 回到原来的全部
	w = f.token(refreshForm(second.RefreshToken), &appA)
	if got := responseScope(t, w); got != flowScope {
		t.Errorf("续期令牌记着的范围变小了: %q", got)
	}
	// 把登录时要的原样再带一遍 (其中有当时就忽略了的): 与登录时给的一样
	asRequested := refreshForm(mustTokenSet(t, w).RefreshToken)
	asRequested.Set("scope", flowScope+" example:admin")
	if got := responseScope(t, f.token(asRequested, &appA)); got != flowScope {
		t.Errorf("照登录时要的再带一遍: %q", got)
	}
}

func TestRefresh_带范围的续期(t *testing.T) {
	t.Run("没开宽限", func(t *testing.T) { testRefreshScope(t, 0) })
	t.Run("开着宽限", func(t *testing.T) { testRefreshScope(t, 10*time.Second) })
}

func TestRefresh_不要openid时不签id_token(t *testing.T) {
	f := newFlowFixture(t)
	form := refreshForm(f.loginAndExchange(t, appA, f.user.ID).RefreshToken)
	form.Set("scope", "email")
	var ts TokenSet
	if err := json.Unmarshal(f.token(form, &appA).Body.Bytes(), &ts); err != nil {
		t.Fatal(err)
	}
	if ts.IDToken != "" || ts.AccessToken == "" || ts.RefreshToken == "" || ts.Scope != "email" {
		t.Errorf("得到 %+v", ts)
	}
}

func TestResourceRefresh_带范围的续期(t *testing.T) {
	f := newResourceFixture(t)
	issue := func(res, scope string) *httptest.ResponseRecorder {
		code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, res, scope), f.user.ID)
		return f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), res), nil)
	}
	refresh := func(token, res, scope string) *httptest.ResponseRecorder {
		form := resourceRefreshForm(mcpClient, token, res)
		form["scope"] = []string{scope}
		return f.token(form, nil)
	}
	first := mustResourceTokens(t, issue(resAPI, ""))
	mustTokenError(t, refresh(first.RefreshToken, resAPI, "api.admin offline_access"), http.StatusBadRequest, ErrCodeInvalidScope, "一项授权过的都没有")
	// 与授权请求同一条规则: 认不得的 (这里是 offline_access, 授权时就忽略了) 忽略, 不因为它拒绝
	w := refresh(first.RefreshToken, resAPI, "api.read offline_access")
	second := mustResourceTokens(t, w)
	if responseScope(t, w) != "api.read" || verifiedClaims(t, second.AccessToken)["scope"] != "api.read" {
		t.Errorf("要一个: %s", w.Body)
	}
	if got := responseScope(t, refresh(second.RefreshToken, resAPI, "")); got != "api.read api.write" {
		t.Errorf("下一次不带范围: %q", got)
	}
	// 没授权过的不会因为续期时带上就给
	limited := mustResourceTokens(t, issue(resAPI, "api.read"))
	w = refresh(limited.RefreshToken, resAPI, "api.read api.write")
	if got := verifiedClaims(t, mustResourceTokens(t, w).AccessToken)["scope"]; got != "api.read" || responseScope(t, w) != "api.read" {
		t.Errorf("续期要到了没授权过的范围: %v", got)
	}
	// 没登记范围的资源: 响应里也写出来 (空串); 续期带的范围与授权时一样忽略
	bare := issue(resBare, "offline_access")
	if got := responseScope(t, bare); got != "" {
		t.Errorf("不分范围的资源: %q", got)
	}
	w = refresh(mustResourceTokens(t, bare).RefreshToken, resBare, "offline_access")
	if got := responseScope(t, w); got != "" {
		t.Errorf("不分范围的资源续期: %q", got)
	}
	if got, has := verifiedClaims(t, mustResourceTokens(t, w).AccessToken)["scope"]; has {
		t.Errorf("不分范围的资源: 令牌带了 scope = %v", got)
	}
}

// 授权过的范围在登记里都没有了: 不签。没有范围的访问令牌说的是「整个资源」, 不能由收窄得出来。
// 交来的凭证没用掉, 登记改回来还能接着用。
func TestResourceToken_授权过的范围不在登记里了就不签(t *testing.T) {
	renamed := strings.Replace(testResourcesYAML, "- name: api.read\n", "- name: api.view\n", 1)
	allGone := strings.Replace(testResourcesYAML, "    scopes:\n      - name: api.read\n      - name: api.write\n", "", 1)
	onlyRead := strings.Replace(testResourcesYAML, "      - name: api.write\n", "", 1)
	bareWithScopes := testResourcesYAML[:strings.Index(testResourcesYAML, "  - resource: "+resGone)] +
		"    scopes:\n      - name: bare.read\n" + testResourcesYAML[strings.Index(testResourcesYAML, "  - resource: "+resGone):]
	for name, c := range map[string]struct {
		resource, granted, changed string
		requested, wantCode        string
	}{
		"改了名":                  {resAPI, "api.read", renamed, "", "invalid_grant"},
		"改了名, 续期带着原来的":         {resAPI, "api.read", renamed, "api.read", ErrCodeInvalidScope},
		"登记的范围全删光了":            {resAPI, "api.read", allGone, "", "invalid_grant"},
		"登记的范围全删光了, 续期带着原来的":   {resAPI, "api.read", allGone, "api.read", ErrCodeInvalidScope},
		"还剩一项, 续期只要被删的那一项":     {resAPI, "api.read api.write", onlyRead, "api.write", ErrCodeInvalidScope},
		"授权时不分范围, 现在登记了":       {resBare, "", bareWithScopes, "", "invalid_grant"},
		"授权时不分范围, 现在登记了, 带着新的": {resBare, "", bareWithScopes, "bare.read", ErrCodeInvalidScope},
	} {
		t.Run(name, func(t *testing.T) {
			f := newResourceFixture(t)
			login := func(verifier string) string {
				return f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifier, c.resource, c.granted), f.user.ID)
			}
			exchange := func(code, verifier string) *httptest.ResponseRecorder {
				return f.token(resourceExchangeForm(mcpClient, code, verifier, mcpClient.redirect(), c.resource), nil)
			}
			refresh := func(token, scope string) *httptest.ResponseRecorder {
				form := resourceRefreshForm(mcpClient, token, c.resource)
				if scope != "" {
					form.Set("scope", scope)
				}
				return f.token(form, nil)
			}
			first := mustResourceTokens(t, exchange(login(verifierA), verifierA))
			pending := login(verifierB)
			original := f.resources.reg

			f.resources.reg = loadTestResources(t, c.changed, flowClientRegistry(t))
			mustTokenError(t, refresh(first.RefreshToken, c.requested), http.StatusBadRequest, c.wantCode, "续期")
			if c.changed != onlyRead { // 还剩一项的, 兑换照给剩下的
				mustTokenError(t, exchange(pending, verifierB), http.StatusBadRequest, "invalid_grant", "兑换")
			}

			// 旧的都没动: 登记改回来, 同一张照样能用, 范围也还是原来的
			f.resources.reg = original
			for what, w := range map[string]*httptest.ResponseRecorder{"续期": refresh(first.RefreshToken, ""), "兑换": exchange(pending, verifierB)} {
				if got := responseScope(t, w); got != c.granted {
					t.Errorf("登记改回来之后%s: scope = %q, 期望 %q", what, got, c.granted)
				}
			}
		})
	}
}

func TestToken_范围参数重复(t *testing.T) {
	f := newFlowFixture(t)
	form := refreshForm(f.loginAndExchange(t, appA, f.user.ID).RefreshToken)
	form["scope"] = []string{"openid", "email"}
	mustTokenError(t, f.token(form, &appA), http.StatusBadRequest, ErrCodeInvalidRequest, "scope 重复")
}
