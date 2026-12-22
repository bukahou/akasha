package op

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// RFC 6749 §6: 续期可以要更小的范围, 只影响这次的令牌; 不能要更大的。续期令牌仍记着原来的全部。
func testRefreshScope(t *testing.T, grace time.Duration) {
	f := newFlowFixture(t)
	if grace > 0 {
		f.withReuse(t, grace)
	}
	ts := f.loginAndExchange(t, appA, f.user.ID)
	narrow := refreshForm(ts.RefreshToken)
	narrow.Set("scope", "openid email")
	larger := refreshForm(ts.RefreshToken)
	larger.Set("scope", flowScope+" example:admin")

	mustTokenError(t, f.token(larger, &appA), http.StatusBadRequest, ErrCodeInvalidScope, "续期要更大的范围")
	w := f.token(narrow, &appA) // 上面那次没有用掉它
	if got := responseScope(t, w); got != "openid email" {
		t.Errorf("响应的 scope = %q", got)
	}
	second := mustTokenSet(t, w)
	if got := verifiedClaims(t, second.AccessToken)["scope"]; got != "openid email" {
		t.Errorf("访问令牌的 scope = %v", got)
	}
	if id := verifiedClaims(t, second.IDToken); id["email"] == nil || id["name"] != nil {
		t.Errorf("id_token 与访问令牌的范围不一致: %v", id)
	}
	if grace > 0 {
		// 宽限内同一张再来: 照样按这次要的给, 照样不能要更大的 (也不当成重放)
		mustTokenError(t, f.token(larger, &appA), http.StatusBadRequest, ErrCodeInvalidScope, "宽限内要更大的范围")
		again := f.token(narrow, &appA)
		if got := responseScope(t, again); got != "openid email" || mustTokenSet(t, again).RefreshToken != second.RefreshToken {
			t.Errorf("宽限内再来: scope = %q", got)
		}
	}
	// 下一次不带 scope: 回到原来的全部
	if got := responseScope(t, f.token(refreshForm(second.RefreshToken), &appA)); got != flowScope {
		t.Errorf("续期令牌记着的范围变小了: %q", got)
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
	mustTokenError(t, refresh(first.RefreshToken, resAPI, "api.read api.admin"), http.StatusBadRequest, ErrCodeInvalidScope, "没授权过的范围")
	w := refresh(first.RefreshToken, resAPI, "api.read")
	second := mustResourceTokens(t, w)
	if responseScope(t, w) != "api.read" || verifiedClaims(t, second.AccessToken)["scope"] != "api.read" {
		t.Errorf("要一个: %s", w.Body)
	}
	if got := responseScope(t, refresh(second.RefreshToken, resAPI, "")); got != "api.read api.write" {
		t.Errorf("下一次不带范围: %q", got)
	}
	// 没登记范围的资源: 响应里也写出来 (空串)
	if got := responseScope(t, issue(resBare, "")); got != "" {
		t.Errorf("不分范围的资源: %q", got)
	}
}

func TestToken_范围参数重复(t *testing.T) {
	f := newFlowFixture(t)
	form := refreshForm(f.loginAndExchange(t, appA, f.user.ID).RefreshToken)
	form["scope"] = []string{"openid", "email"}
	mustTokenError(t, f.token(form, &appA), http.StatusBadRequest, ErrCodeInvalidRequest, "scope 重复")
}
