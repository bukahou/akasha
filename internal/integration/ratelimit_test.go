package integration_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/op"
	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// TestToken_按来源地址限流 真实的 op handler 包在全局中间件 (server.Wrap) 里, /token 按来源
// 地址限流: 阈值以内照常换到令牌 (200), 超出回 429 (与协议其余错误同形); 别的来源不受影响。
// 协议端点用 interopEnv 装配 (真实的 Handler、Service、签名密钥与数据库存储)。
func TestToken_按来源地址限流(t *testing.T) {
	const burst = 3
	e := newInteropEnv(t)
	lim, err := ratelimit.NewMemory(ratelimit.Rule{Rate: 0.001, Burst: burst}, 100)
	if err != nil {
		t.Fatal(err)
	}
	h := server.Wrap(e.server.Config.Handler, server.Options{Routes: server.Routes{"/token": {Class: server.ClassToken}}, Limits: server.SourceLimits{
		Token: server.SourceLimit{Limiter: lim, Reject: op.WriteRateLimited},
	}})
	exchangeFrom := func(source string) *httptest.ResponseRecorder {
		code := e.authorize(t, e.server.URL+"/authorize?"+url.Values{
			"response_type":         {"code"},
			"client_id":             {e.clientID},
			"redirect_uri":          {e.redirect},
			"scope":                 {"openid email profile offline_access"},
			"state":                 {"state-123"},
			"code_challenge":        {pkceS256(sourceLimitVerifier)},
			"code_challenge_method": {"S256"},
		}.Encode())
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"code_verifier": {sourceLimitVerifier},
			"redirect_uri":  {e.redirect},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// Basic 里的凭证先按表单编码 (RFC 6749 §2.3.1): interopSecret 含有要编码的字符
		r.SetBasicAuth(url.QueryEscape(e.clientID), url.QueryEscape(interopSecret))
		r.RemoteAddr = source
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for range burst {
		mustTokenSet(t, exchangeFrom("198.51.100.1:4000"))
	}
	w := exchangeFrom("198.51.100.1:4000")
	mustRateLimited(t, w, "同一来源超出阈值")
	if w.Header().Get(server.RequestIDHeader) == "" {
		t.Error("429 应带请求编号")
	}
	// 对照: 别的来源照常
	mustTokenSet(t, exchangeFrom("198.51.100.2:4000"))
}

// sourceLimitVerifier PKCE verifier, 满足 RFC 7636 的长度与字符集。
const sourceLimitVerifier = "source-limit-verifier-0123456789-0123456789-0123"

// pkceS256 PKCE challenge, 按 RFC 7636 §4.2 独立计算 (不借用被测代码里的同名函数)。
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// 以下几个断言与 op 包流程测试里的同名断言相同 (那边的装置在库里, 这里引用不到)。

func mustTokenSet(t *testing.T, w *httptest.ResponseRecorder) op.TokenSet {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("/token 返回 %d, 期望 200: %s", w.Code, w.Body.String())
	}
	var ts op.TokenSet
	if err := json.Unmarshal(w.Body.Bytes(), &ts); err != nil {
		t.Fatalf("/token 响应不是合法 JSON: %v", err)
	}
	if ts.IDToken == "" || ts.AccessToken == "" || ts.RefreshToken == "" {
		t.Fatalf("/token 响应缺票: %s", w.Body.String())
	}
	return ts
}

// mustRateLimited 断言 429: 响应体与 /token 其余错误同形且不缓存, 带 Retry-After。
func mustRateLimited(t *testing.T, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	mustTokenError(t, w, http.StatusTooManyRequests, op.ErrCodeTemporarilyUnavailable, why)
	secs, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || secs < 1 {
		t.Errorf("%s: Retry-After = %q, 应为正整数秒", why, w.Header().Get("Retry-After"))
	}
}

// mustTokenError 断言 /token 的错误响应 (RFC 6749 §5.2): 状态码与 error 对得上,
// 说明只含规范允许的字符, 且和成功响应一样不许缓存。
func mustTokenError(t *testing.T, w *httptest.ResponseRecorder, status int, code, why string) {
	t.Helper()
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("%s: /token 返回 %d, 响应体不是 JSON: %v", why, w.Code, err)
		return
	}
	if w.Code != status || body.Error != code {
		t.Errorf("%s: /token 返回 %d %q (%s), 期望 %d %s", why, w.Code, body.Error, body.Description, status, code)
	}
	assertProtocolText(t, why+" 的 error_description", body.Description)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: 错误响应的 Cache-Control = %q, 期望 no-store", why, got)
	}
}

// assertProtocolText RFC 6749 §5.2 / §4.1.2.1: error 与 error_description 只能用
// %x20-21 / %x23-5B / %x5D-7E (ASCII 可打印字符, 不含 " 与 \)。
func assertProtocolText(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			t.Errorf("%s 含 RFC 6749 不允许的字符 %q: %q", what, r, s)
			return
		}
	}
}
