package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (f *flowFixture) revokeToken(form url.Values, c *flowClient) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c != nil {
		r.SetBasicAuth(c.id, c.secret)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// TestRevoke ⭐ RFC 7009: 客户端作废自己的 refresh, 整个家族一起作废; 不是重放。
func TestRevoke(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	first := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	second := mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, first.RefreshToken, resAPI), nil))
	other := f.loginAndExchange(t, appA, f.user.ID)

	// 交来旧的那张 (已滚动掉): 照样作废整个家族, 包括新的那张
	w := f.revokeToken(url.Values{"token": {first.RefreshToken}, "token_type_hint": {"refresh_token"}, "client_id": {mcpClient.id}}, nil)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("撤销返回 %d: %s", w.Code, w.Body.String())
	}
	mustInvalidGrant(t, f.token(resourceRefreshForm(mcpClient, second.RefreshToken, resAPI), nil), "撤销后用同家族的新 refresh")
	for _, rt := range f.store.refreshes {
		if rt.ClientID == mcpClient.id && rt.TokenHash == HashOpaque(second.RefreshToken) && rt.Revoked {
			t.Error("撤销被记成了吊销 (再出现会被当成重放)")
		}
	}
	// 对照: 别的授权不受影响
	mustTokenSet(t, f.token(refreshForm(other.RefreshToken), &appA))
}

// TestRevoke_必须被拒与照样回200 查不到的、访问令牌 → 200 不动任何东西;
// 别的客户端的 → 拒绝且不动; 没认证、缺参数、参数重复 → 拒绝。
func TestRevoke_必须被拒与照样回200(t *testing.T) {
	f := newResourceFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)

	for name, token := range map[string]string{"随便一个串": "no-such-token", "别的客户端的访问令牌": f.loginAndExchange(t, appB, f.user.ID).AccessToken} {
		if w := f.revokeToken(url.Values{"token": {token}}, &appA); w.Code != http.StatusOK {
			t.Errorf("%s: 返回 %d, 期望 200 (RFC 7009 §2.2)", name, w.Code)
		}
	}
	w := f.revokeToken(url.Values{"token": {ts.RefreshToken}}, &appB)
	mustTokenError(t, w, http.StatusBadRequest, "unauthorized_client", "别的客户端来撤销")
	if w := f.revokeToken(url.Values{"token": {ts.RefreshToken}}, &flowClient{id: appA.id, secret: "wrong"}); w.Code != http.StatusUnauthorized {
		t.Errorf("secret 不对: %d", w.Code)
	}
	if w := f.revokeToken(url.Values{"token": {ts.RefreshToken}, "client_id": {appA.id}}, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("confidential 客户端不带 secret: %d", w.Code)
	}
	mustTokenError(t, f.revokeToken(url.Values{}, &appA), http.StatusBadRequest, "invalid_request", "缺 token")
	mustTokenError(t, f.revokeToken(url.Values{"token": {ts.RefreshToken, "x"}}, &appA), http.StatusBadRequest, "invalid_request", "token 重复")
	// 上面全都没动它: 主人照常能刷新
	ts = mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
	// 对照: 主人来撤销, 撤销后不能再刷新
	if w := f.revokeToken(url.Values{"token": {ts.RefreshToken}}, &appA); w.Code != http.StatusOK {
		t.Fatalf("主人撤销: %d", w.Code)
	}
	mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appA), "撤销后刷新")
}

// RFC 7009 §2.2.1: 交来的是本服务签给这个客户端的访问令牌 —— 签出去收不回, 照实说「撤销不了这种」, 不回 200 冒充撤销了。
func TestRevoke_自己的访问令牌(t *testing.T) {
	f := newResourceFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	mcp := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))

	mustTokenError(t, f.revokeToken(url.Values{"token": {ts.AccessToken}, "token_type_hint": {"access_token"}}, &appA),
		http.StatusBadRequest, "unsupported_token_type", "登录的访问令牌")
	mustTokenError(t, f.revokeToken(url.Values{"token": {mcp.AccessToken}, "client_id": {mcpClient.id}}, nil),
		http.StatusBadRequest, "unsupported_token_type", "给资源的访问令牌")
	mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA)) // 什么都没作废

	expired := verifiedClaims(t, ts.AccessToken)
	expired["exp"] = time.Now().Add(-time.Minute).Unix()
	for name, c := range map[string]struct {
		token  string
		client *flowClient
	}{
		"别的客户端的访问令牌": {ts.AccessToken, &appB}, // 不告诉它这是什么
		"已过期的访问令牌":   {resign(t, typAccessToken, expired), &appA},
		"id_token":   {ts.IDToken, &appA},
		"签名不对的":      {ts.AccessToken[:len(ts.AccessToken)-6] + "AAAAAA", &appA},
	} {
		if w := f.revokeToken(url.Values{"token": {c.token}}, c.client); w.Code != http.StatusOK || w.Body.Len() != 0 {
			t.Errorf("%s: %d %s, 期望 200 什么都不说", name, w.Code, w.Body)
		}
	}
}
