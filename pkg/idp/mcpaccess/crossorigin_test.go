package mcpaccess_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
)

const inspectorOrigin = "https://inspector.example.test"

// fromPage 网页 (origin) 里的脚本发出的一次请求。
func fromPage(method, target, origin string, body url.Values) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body.Encode()))
	r.Header.Set("Origin", origin)
	if body != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return r
}

// readable 浏览器肯不肯把这个响应交给 origin 的脚本。带 cookie 的跨源请求任何一处都不许。
func readable(res *http.Response, origin string) bool {
	if res.Header.Get("Access-Control-Allow-Credentials") != "" || len(res.Header.Values("Access-Control-Allow-Origin")) != 1 {
		return false
	}
	allowed := res.Header.Get("Access-Control-Allow-Origin")
	return allowed == "*" || allowed == origin
}

// 签发方的说明、令牌、撤销: 任何网页都能调, 出错的响应也读得到 (否则程序只看见「网络错误」)。授权端点是整页跳转, 不放行。
func TestCrossOrigin_签发方(t *testing.T) {
	w := newWorld(t)
	for path, method := range map[string]string{
		"/.well-known/oauth-authorization-server": http.MethodGet, "/connect/token": http.MethodPost, "/connect/revoke": http.MethodPost,
		"/.well-known/oauth-protected-resource/mcp": http.MethodGet,
	} {
		if res := w.do(fromPage(method, issuer+path, inspectorOrigin, nil)); !readable(res, inspectorOrigin) {
			t.Errorf("%s %s: %d, 网页读不到: %v", method, path, res.StatusCode, res.Header)
		}
		ask := fromPage(http.MethodOptions, issuer+path, inspectorOrigin, nil)
		ask.Header.Set("Access-Control-Request-Method", method)
		ask.Header.Set("Access-Control-Request-Headers", "authorization, mcp-protocol-version")
		res := w.do(ask)
		if res.StatusCode != http.StatusNoContent || !readable(res, inspectorOrigin) || res.Header.Get("Access-Control-Allow-Methods") != method ||
			res.Header.Get("Access-Control-Allow-Headers") != "Authorization, *" {
			t.Errorf("先问的那一次 %s: %d %v", path, res.StatusCode, res.Header)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodOptions} {
		if res := w.do(fromPage(method, issuer+"/connect/authorize", inspectorOrigin, nil)); res.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("授权端点对网页放行了跨源 (%s): %v", method, res.Header)
		}
	}
}

// MCP 地址: 只有列出的来源能读到响应, 包括「没有令牌」的那份质询; 浏览器先问的那一次不带令牌, 不能当成没有令牌拒绝。
func TestCrossOrigin_MCP地址(t *testing.T) {
	w := newWorld(t, func(c *mcpaccess.Config) { c.Server.AllowedOrigins = []string{inspectorOrigin} })
	b, call := w.protect(mcpaccess.ProtectOptions{ScopesFor: scopesFor})
	token := w.connect("alice", programURL, webCallback).AccessToken
	from := func(origin string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Origin", origin) }
	}
	preflight := func(origin string) func(*http.Request) {
		return func(r *http.Request) {
			r.Method = http.MethodOptions
			r.Header.Set("Origin", origin)
			r.Header.Set("Access-Control-Request-Method", http.MethodPost)
		}
	}

	if res := call("", listTools, from(inspectorOrigin)); res.StatusCode != http.StatusUnauthorized || !readable(res, inspectorOrigin) ||
		!strings.Contains(res.Header.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Errorf("没带令牌的质询, 网页读不到: %d %v", res.StatusCode, res.Header)
	}
	if res := call(token, listTools, from(inspectorOrigin)); res.StatusCode != http.StatusOK || !readable(res, inspectorOrigin) || res.Header.Get("Vary") != "Origin" {
		t.Errorf("带令牌的调用: %d %v", res.StatusCode, res.Header)
	}
	b.calls = 0
	if res := call("", "", preflight(inspectorOrigin)); res.StatusCode != http.StatusNoContent || !readable(res, inspectorOrigin) ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), http.MethodPost) || b.calls != 0 {
		t.Errorf("先问的那一次: %d %v (下游 %d 次)", res.StatusCode, res.Header, b.calls)
	}
	const evil = "https://evil.example.test"
	for name, edit := range map[string]func(*http.Request){"调用": from(evil), "先问": preflight(evil)} {
		if res := call(token, listTools, edit); res.StatusCode != http.StatusForbidden || readable(res, evil) {
			t.Errorf("别的来源%s: %d %v", name, res.StatusCode, res.Header)
		}
	}
	// 不是网页的程序: 不带来源, 响应里也没有跨源的头; 它发来的 OPTIONS 照常要令牌
	if res := call(token, listTools); res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("没带来源的响应里有跨源的头: %v", res.Header)
	}
	if res := call("", "", func(r *http.Request) { r.Method = http.MethodOptions }); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("没带来源的 OPTIONS: %d, 期望 401", res.StatusCode)
	}
}
