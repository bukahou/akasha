package op

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// ctxProbeKey 测试放进请求 ctx 的标记。
type ctxProbeKey struct{}

// ctxRecordingVerifier 记下验签时收到的 ctx 里有没有请求带的标记, 一律验签失败。
type ctxRecordingVerifier struct {
	sawRequestCtx []bool
}

func (v *ctxRecordingVerifier) record(ctx context.Context) {
	v.sawRequestCtx = append(v.sawRequestCtx, ctx.Value(ctxProbeKey{}) == "request")
}

func (v *ctxRecordingVerifier) VerifyToken(ctx context.Context, _ string, _ ...jwt.ParserOption) (*jwt.Token, error) {
	v.record(ctx)
	return nil, errors.New("测试: 验签失败")
}

func (v *ctxRecordingVerifier) VerifyTokenIgnoringExpiry(ctx context.Context, _ string) (*jwt.Token, error) {
	v.record(ctx)
	return nil, errors.New("测试: 验签失败")
}

// TestVerifier_收到请求的ctx /userinfo 与登出验签时把请求的 ctx 交给验证方: 验证方为找公钥
// 可能查库, 客户端断开或请求超时时那次查询要跟着结束。
func TestVerifier_收到请求的ctx(t *testing.T) {
	v := &ctxRecordingVerifier{}
	h := newTestHandler(t, HandlerDeps{Clients: flowRegistry(t), Verifier: v, Issuer: testIssuer})
	mux := http.NewServeMux()
	h.Register(mux)
	serve := func(r *http.Request) {
		mux.ServeHTTP(httptest.NewRecorder(), r.WithContext(context.WithValue(r.Context(), ctxProbeKey{}, "request")))
	}

	r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer some.token.value")
	serve(r)
	serve(httptest.NewRequest(http.MethodGet, "/end_session?id_token_hint=some.token.value&post_logout_redirect_uri=https://app.example.test/bye", nil))

	if len(v.sawRequestCtx) != 2 {
		t.Fatalf("验签被调用 %d 次, 期望 2 (/userinfo 与登出各一次)", len(v.sawRequestCtx))
	}
	for i, saw := range v.sawRequestCtx {
		if !saw {
			t.Errorf("第 %d 次验签收到的不是请求的 ctx", i+1)
		}
	}
}
