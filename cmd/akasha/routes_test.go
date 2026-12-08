package main

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bukahou/akasha/internal/federation"
	"github.com/bukahou/akasha/internal/login"
	"github.com/bukahou/akasha/internal/op"
	"github.com/bukahou/akasha/internal/ratelimit"
	"github.com/bukahou/akasha/internal/server"
)

// TestRoutePolicies_协议端点的待遇 ⭐ 每个协议端点归哪一类限流、放不放行跨源 (锁住整张表:
// 多一个、少一个、归错一类都红)。路径只写在 op 的路由表里, 这里是对外行为的核对。
func TestRoutePolicies_协议端点的待遇(t *testing.T) {
	want := server.Routes{
		"/token":                            {Class: server.ClassToken, CrossOrigin: true},
		"/revoke":                           {Class: server.ClassToken, CrossOrigin: true},
		"/userinfo":                         {Class: server.ClassUserinfo, CrossOrigin: true},
		"/jwks":                             {Class: server.ClassPublic, CrossOrigin: true},
		"/.well-known/openid-configuration": {Class: server.ClassPublic, CrossOrigin: true},
		"/.well-known/oauth-authorization-server": {Class: server.ClassPublic, CrossOrigin: true},
		"/authorize":   {Class: server.ClassBrowser},
		"/end_session": {Class: server.ClassBrowser},
	}
	got := routePolicies(op.Endpoints())
	if !maps.Equal(got, want) {
		t.Errorf("路径表 = %v\n期望 %v", got, want)
	}
	for _, e := range op.Endpoints() {
		if _, ok := policyByKind[e.Kind]; !ok {
			t.Errorf("%s 的种类 %d 没有对应的待遇 (会按默认的浏览器一类、不放行跨源处理)", e.Path, e.Kind)
		}
	}
}

// recordingLimiter 记下被问了几次 (永远放行)。
type recordingLimiter struct{ calls int }

func (l *recordingLimiter) Take(context.Context, string) ratelimit.Decision {
	l.calls++
	return ratelimit.Decision{Allowed: true}
}

// TestRoutePolicies_经过全局中间件 ⭐ 经过真实的全局中间件时, 每个路径进了哪一类的账、带不带
// 跨源头。协议端点以外的路径 (登录页、联邦往返、同意页等) 都按浏览器一类、不放行跨源; 探针不限。
func TestRoutePolicies_经过全局中间件(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	cases := map[string]struct {
		class string // 进了哪一类的账; 空 = 不限
		cors  bool
	}{
		"/token": {"token", true}, "/revoke": {"token", true},
		"/userinfo": {"userinfo", true},
		"/jwks":     {"public", true}, "/.well-known/openid-configuration": {"public", true},
		"/.well-known/oauth-authorization-server": {"public", true},
		"/authorize": {"browser", false}, "/end_session": {"browser", false},
		"/login": {"browser", false}, "/federation/google/start": {"browser", false},
		"/federation/google/callback": {"browser", false}, "/consent": {"browser", false},
		"/account/authorized-apps": {"browser", false}, "/": {"browser", false},
		"/privacy": {"browser", false}, "/no/such/path": {"browser", false},
		"/healthz": {"", false}, "/readyz": {"", false},
	}
	for path, c := range cases {
		limiters := map[string]*recordingLimiter{"token": {}, "userinfo": {}, "public": {}, "browser": {}}
		h := server.Wrap(mux, server.Options{
			Routes: routePolicies(op.Endpoints()),
			Limits: server.SourceLimits{
				Token:    server.SourceLimit{Limiter: limiters["token"]},
				Userinfo: server.SourceLimit{Limiter: limiters["userinfo"]},
				Public:   server.SourceLimit{Limiter: limiters["public"]},
				Browser:  server.SourceLimit{Limiter: limiters["browser"]},
			},
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		for name, l := range limiters {
			if want := btoi(name == c.class); l.calls != want {
				t.Errorf("%s: %s 一类被问了 %d 次, 期望 %d", path, name, l.calls, want)
			}
		}
		if got := w.Header().Get("Access-Control-Allow-Origin") != ""; got != c.cors {
			t.Errorf("%s: 跨源放行 = %v, 期望 %v", path, got, c.cors)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestLoginReasons_联邦与登录页一致 联邦流程带回登录页的原因码, 与登录页认得的是同一组值
// (两个包互不依赖, 各写一份常量, 这里核对)。对不上时登录页不显示提示, 用户看不出为什么回来了。
func TestLoginReasons_联邦与登录页一致(t *testing.T) {
	pairs := []struct{ federation, login string }{
		{federation.ReasonCancelled, login.ReasonCancelled},
		{federation.ReasonState, login.ReasonState},
		{federation.ReasonUpstream, login.ReasonUpstream},
		{federation.ReasonUnavailable, login.ReasonUnavailable},
		{federation.ReasonBanned, login.ReasonBanned},
		{federation.ReasonInternal, login.ReasonInternal},
	}
	for _, p := range pairs {
		if p.federation != p.login {
			t.Errorf("联邦的原因码 %q 与登录页的 %q 不一致", p.federation, p.login)
		}
	}
}
