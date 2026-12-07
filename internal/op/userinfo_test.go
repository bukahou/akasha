package op

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/internal/account"
)

// TestAccessTokenSubject 已验证的令牌能不能当 access_token 用, 以及反查用哪两个值。
//
// 验签只证明"这张票是本服务签的", 不证明"这张票该拿来干这个"。
func TestAccessTokenSubject(t *testing.T) {
	valid := func() *jwt.Token {
		return &jwt.Token{
			Header: map[string]any{"typ": "at+jwt"},
			Claims: accessTokenClaims(testBase(), testGrant(), testIssuer, "test-jti", time.Unix(1700003600, 0)),
		}
	}

	t.Run("正常的 access_token 放行", func(t *testing.T) {
		clientID, sub, reason := accessTokenSubject(valid())
		if reason != "" {
			t.Fatalf("合法 token 被拒: %s", reason)
		}
		if clientID != "some-client" || sub != "pairwise-sub-value" {
			t.Errorf("(client_id, sub) = (%q, %q), 期望取自 client_id 与 sub", clientID, sub)
		}
	})

	t.Run("typ 写全称 application/at+jwt 也放行", func(t *testing.T) {
		tok := valid()
		tok.Header["typ"] = "application/AT+JWT"
		if _, _, reason := accessTokenSubject(tok); reason != "" {
			t.Errorf("被拒: %s (RFC 7515 §4.1.9: 媒体类型不区分大小写, 可省略 application/)", reason)
		}
	})

	for name, mutate := range map[string]func(*jwt.Token){
		"typ 是 JWT":   func(tok *jwt.Token) { tok.Header["typ"] = "JWT" },
		"没有 typ":      func(tok *jwt.Token) { delete(tok.Header, "typ") },
		"缺 sub":       func(tok *jwt.Token) { delete(tok.Claims.(jwt.MapClaims), "sub") },
		"缺 client_id": func(tok *jwt.Token) { delete(tok.Claims.(jwt.MapClaims), "client_id") },
		"拿 id_token 冒充": func(tok *jwt.Token) {
			tok.Header["typ"] = "JWT"
			tok.Claims = idTokenClaims(testBase(), &testUser, testGrant(), time.Unix(1700000600, 0))
		},
	} {
		t.Run(name+"必须拒", func(t *testing.T) {
			tok := valid()
			mutate(tok)
			clientID, sub, reason := accessTokenSubject(tok)
			if reason == "" {
				t.Fatal("被放行")
			}
			if clientID != "" || sub != "" {
				t.Errorf("拒绝时返回了 (%q, %q) —— 调用方若忘了看 reason 就会拿它去查库", clientID, sub)
			}
		})
	}
}

func (f *flowFixture) userinfo(authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// mustInvalidToken 断言 /userinfo 以 RFC 6750 §3.1 的 invalid_token 拒绝: 401 + WWW-Authenticate。
func mustInvalidToken(t *testing.T, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	if w.Code != http.StatusUnauthorized {
		t.Errorf("%s: /userinfo 返回 %d, 期望 401", why, w.Code)
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer ") || !strings.Contains(got, `error="invalid_token"`) {
		t.Errorf("%s: WWW-Authenticate = %q, 期望 Bearer … error=\"invalid_token\"", why, got)
	}
}

// resign 用测试签名密钥按给定的 typ 与 claims 重签一张令牌。
func resign(t *testing.T, typ string, claims jwt.MapClaims) string {
	t.Helper()
	tok, err := testSigner{}.SignClaims(typ, claims)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	return tok
}

// TestUserinfo_正常 合法的 access_token 换到用户资料, sub 与令牌里的一致。
func TestUserinfo_正常(t *testing.T) {
	f := newFlowFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)

	w := f.userinfo("Bearer " + ts.AccessToken)
	if w.Code != http.StatusOK {
		t.Fatalf("/userinfo 返回 %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是 JSON: %v", err)
	}
	if body["sub"] != PairwiseSub(appA.id, f.user.InternalID, flowSalt) || body["email"] != f.user.Email {
		t.Errorf("响应 = %v, 期望 pairwise sub 与该用户的邮箱", body)
	}
	if _, ok := body["preferred_username"]; ok {
		t.Error("响应带了 preferred_username —— 全库唯一的用户名会让应用之间认出同一个人")
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, 期望 no-store", got)
	}
}

// TestUserinfo_不带令牌 RFC 6750 §3.1: 没有任何认证信息时回 401 与 realm, 不带错误码。
func TestUserinfo_不带令牌(t *testing.T) {
	f := newFlowFixture(t)
	w := f.userinfo("")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("返回 %d, 期望 401", w.Code)
	}
	if got := w.Header().Get("WWW-Authenticate"); got != `Bearer realm="akasha"` {
		t.Errorf("WWW-Authenticate = %q, 期望只有 realm", got)
	}
}

// TestUserinfo_令牌被拒 签名合法、却不能拿来换资料的各种令牌。
// 每一张都由合法 access_token 的 claims 改一处重签: 对照 (原样重签) 必须通过。
func TestUserinfo_令牌被拒(t *testing.T) {
	f := newFlowFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)
	claims := func() jwt.MapClaims { return verifiedClaims(t, ts.AccessToken) }
	with := func(k string, v any) jwt.MapClaims { c := claims(); c[k] = v; return c }

	if w := f.userinfo("Bearer " + resign(t, "at+jwt", claims())); w.Code != http.StatusOK {
		t.Fatalf("对照: 原样重签的 access_token 返回 %d, 期望 200 —— 装置不对", w.Code)
	}

	for why, token := range map[string]string{
		"不是 JWT":                   "not-a-jwt",
		"id_token":                 ts.IDToken,
		"typ 是 JWT 的 access_token": resign(t, "JWT", claims()),
		"iss 是别的服务":                resign(t, "at+jwt", with("iss", "https://elsewhere.test")),
		"aud 是别的资源服务器":             resign(t, "at+jwt", with("aud", "https://api.example.test")),
		"aud 是 client":             resign(t, "at+jwt", with("aud", appA.id)),
		"sub 在映射里查不到":              resign(t, "at+jwt", with("sub", strings.Repeat("0", 64))),
		"client_id 与签发时的不同 (映射对不上)": resign(t, "at+jwt", with("client_id", appB.id)),
	} {
		mustInvalidToken(t, f.userinfo("Bearer "+token), why)
	}
}

// TestUserinfo_封禁用户 令牌在过期前仍能验签通过, 但账号停用后它代表的授权已不成立:
// 401 invalid_token (RFC 6750 §3.1), 不是非标准的 403。
func TestUserinfo_封禁用户(t *testing.T) {
	f := newFlowFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)
	if w := f.userinfo("Bearer " + ts.AccessToken); w.Code != http.StatusOK {
		t.Fatalf("对照: 封禁之前返回 %d, 期望 200", w.Code)
	}
	f.users.setStatus(f.user.ID, account.StatusBanned)
	mustInvalidToken(t, f.userinfo("Bearer "+ts.AccessToken), "封禁之后")
}
