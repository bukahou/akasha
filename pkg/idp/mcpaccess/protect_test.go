package mcpaccess_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
)

const metadataURL = "https://app.example.test/.well-known/oauth-protected-resource/mcp"

// scopesFor 示例: add_note 要 read 与 write, 其余只要 read; ping 什么都不要; broken 返回没登记的。
func scopesFor(call mcpaccess.Call) []string {
	switch {
	case call.Method == "ping":
		return nil
	case call.Method == "tools/call" && call.Name == "add_note":
		return []string{"read", "write"}
	case call.Method == "tools/call" && call.Name == "write_only", call.Method == "resources/read" && call.Name == "note://secret":
		return []string{"write"}
	case call.Name == "broken":
		return []string{"admin"}
	}
	return []string{"read"}
}

// behind 记下交给下游的请求。
type behind struct {
	calls  int
	body   string
	header http.Header
	length int64
	caller *mcpaccess.Caller
}

func (b *behind) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	b.calls++
	raw, _ := io.ReadAll(r.Body)
	b.body, b.header, b.length, b.caller = string(raw), r.Header.Clone(), r.ContentLength, mcpaccess.CallerFrom(r.Context())
}

func (w *world) protect(opts mcpaccess.ProtectOptions) (*behind, func(token, body string, edit ...func(*http.Request)) *http.Response) {
	w.t.Helper()
	b := &behind{}
	h := w.m.Protect(b, opts)
	return b, func(token, body string, edit ...func(*http.Request)) *http.Response {
		r := httptest.NewRequest(http.MethodPost, serverURL, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		for _, f := range edit {
			f(r)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result()
	}
}

func toolCall(name string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`
}

const listTools = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

// mustRefuse 没交给下游, 状态码与 WWW-Authenticate 逐字相同 (challenge 为空 = 没有这个头)。
func (w *world) mustRefuse(b *behind, res *http.Response, status int, challenge, why string) {
	w.t.Helper()
	if got := res.Header.Get("WWW-Authenticate"); res.StatusCode != status || got != challenge {
		w.t.Errorf("%s: %d %q\n期望 %d %q", why, res.StatusCode, got, status, challenge)
	}
	if b.calls != 0 {
		w.t.Errorf("%s: 交给了下游", why)
		b.calls = 0
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		w.t.Errorf("%s: 可以被缓存", why)
	}
}

func TestProtect_逐种情况(t *testing.T) {
	w := newWorld(t)
	b, call := w.protect(mcpaccess.ProtectOptions{ScopesFor: scopesFor})
	ts := w.connect("alice", programURL, webCallback)
	noToken := `Bearer resource_metadata="` + metadataURL + `", scope="read"`
	invalid := `Bearer error="invalid_token", error_description="the access token is invalid, expired or revoked", resource_metadata="` + metadataURL + `", scope="read"`

	for why, edit := range map[string]func(*http.Request){
		"没有 Authorization": func(*http.Request) {},
		"别的认证方式":           func(r *http.Request) { r.SetBasicAuth("a", ts.AccessToken) },
		"Bearer 后面是空的":     func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		"令牌放在查询串":          func(r *http.Request) { r.URL.RawQuery = "access_token=" + ts.AccessToken },
		"令牌放在表单": func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Body = io.NopCloser(strings.NewReader("access_token=" + ts.AccessToken))
		},
	} {
		w.mustRefuse(b, call("", listTools, edit), http.StatusUnauthorized, noToken, why)
	}
	w.mustRefuse(b, call(strings.Repeat("a", 64), listTools), http.StatusUnauthorized, invalid, "没签过的令牌")
	w.mustRefuse(b, call(ts.RefreshToken, listTools), http.StatusUnauthorized, invalid, "续期令牌")
	w.mustRefuse(b, call(ts.AccessToken, listTools, func(r *http.Request) { r.Header.Add("Authorization", "Bearer x") }), http.StatusUnauthorized, invalid, "两个 Authorization")
	w.mustRefuse(b, call(ts.AccessToken, toolCall("add_note")), http.StatusForbidden,
		`Bearer error="insufficient_scope", error_description="this call needs more permissions", resource_metadata="`+metadataURL+`", scope="read write"`, "权限不够")
	w.mustRefuse(b, call(ts.AccessToken, toolCall("write_only")), http.StatusForbidden,
		`Bearer error="insufficient_scope", error_description="this call needs more permissions", resource_metadata="`+metadataURL+`", scope="read write"`, "只要 write 的, 也要列出已有的 read")

	w.acc.set("alice", false, nil)
	w.mustRefuse(b, call(ts.AccessToken, listTools), http.StatusForbidden, "", "账号停用")
	w.acc.set("alice", true, errors.New("db down"))
	res := call(ts.AccessToken, listTools)
	w.mustRefuse(b, res, http.StatusServiceUnavailable, "", "查不了账号")
	if res.Header.Get("Retry-After") == "" {
		t.Error("503 没说多久之后再来")
	}
	w.acc.set("alice", true, nil)

	// 通过: 正文原样, 是谁在 ctx 里, 令牌不在交给下游的请求里
	var original *http.Request
	res = call(ts.AccessToken, toolCall("list_notes"), func(r *http.Request) { r.Header.Set("Mcp-Session-Id", "s"); original = r })
	if res.StatusCode != http.StatusOK || b.calls != 1 || b.body != toolCall("list_notes") || b.length != int64(len(b.body)) || b.header.Get("Mcp-Session-Id") != "s" {
		t.Fatalf("应交给下游: %d %+v", res.StatusCode, b)
	}
	if b.caller == nil || b.caller.UserID != "alice" || !slices.Equal(b.caller.Scopes, []string{"read"}) || b.caller.Program.ID != programURL {
		t.Errorf("是谁: %+v", b.caller)
	}
	for name, values := range b.header {
		if name == "Authorization" || strings.Contains(strings.Join(values, " "), ts.AccessToken) {
			t.Errorf("令牌交给了下游: %s", name)
		}
	}
	if original.Header.Get("Authorization") == "" {
		t.Error("改动了外层手里的请求")
	}
	if strings.Contains(w.logs.String(), ts.AccessToken) {
		t.Error("令牌原文进了日志")
	}

	// 断开之后下一次就被拒
	if err := w.m.Disconnect(t.Context(), "alice", programURL); err != nil {
		t.Fatal(err)
	}
	b.calls = 0
	w.mustRefuse(b, call(ts.AccessToken, listTools), http.StatusUnauthorized, invalid, "断开之后")
}

func TestCallerFrom_不在保护之内(t *testing.T) {
	c := mcpaccess.CallerFrom(t.Context())
	if c != nil || c.HasScope("read") {
		t.Errorf("没经过 Protect 时: %+v", c)
	}
}

// 要什么权限只看正文: 头是对方写的, 可以和正文不一致, 旧版协议的程序也不发。
func TestProtect_按正文判断权限(t *testing.T) {
	w := newWorld(t)
	b, call := w.protect(mcpaccess.ProtectOptions{ScopesFor: scopesFor, MaxBodyBytes: 4096})
	token := w.connect("alice", programURL, webCallback).AccessToken
	writer := w.connect("bob", programURL, webCallback, "scope", "write").AccessToken

	for _, c := range []struct {
		why, body string
		status    int
	}{
		{"读", toolCall("list_notes"), 200},
		{"改", toolCall("add_note"), 403},
		{"正文在前, 键的顺序无所谓", `{"params":{"arguments":{"name":"list_notes"},"name":"add_note"},"method":"tools/call","id":1,"jsonrpc":"2.0"}`, 403},
		{"用转义写的名字", `{"jsonrpc":"2.0","id":1,"method":"tools\/call","params":{"name":"add\u005fnote"}}`, 403},
		{"资源按地址", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"note://secret"}}`, 403},
		{"一批里有一个要改的", `[` + toolCall("list_notes") + `,` + toolCall("add_note") + `]`, 403},
		{"一批都是读", `[` + toolCall("list_notes") + `,` + listTools + `]`, 200},
		{"没有 params", listTools, 200},
		{"通知", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 200},
		{"对服务端的回答, 没有 method", `{"jsonrpc":"2.0","id":1,"result":{}}`, 200},
		// 看不准是哪一个的, 不放行: 下游的解析可能取到另一个
		{"method 出现两次", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"add_note"}}`, 400},
		{"name 出现两次", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_notes","name":"add_note"}}`, 400},
		{"键只差大小写", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_notes","Name":"add_note"}}`, 400},
		{"键的大小写不对", `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"add_note"}}`, 400},
		{"后面还有东西", toolCall("add_note") + `x`, 400},
		{"两个 JSON", listTools + toolCall("add_note"), 400},
		{"不是 JSON", `name=add_note`, 400},
		{"不是对象", `"tools/call"`, 400},
		{"method 不是字符串", `{"jsonrpc":"2.0","id":1,"method":1}`, 400},
		{"params 不是对象", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["add_note"]}`, 400},
		{"不是 UTF-8", strings.Replace(toolCall("add_note"), "add", "add\xff", 1), 400},
		{"太长", toolCall(strings.Repeat("a", 4096)), 413},
		{"返回了没登记的权限", toolCall("broken"), 500},
	} {
		b.calls = 0
		// 头总是说成只读的那个工具
		res := call(token, c.body, func(r *http.Request) {
			r.Header.Set("Mcp-Method", "tools/call")
			r.Header.Set("Mcp-Name", "list_notes")
		})
		if res.StatusCode != c.status || (b.calls == 1) != (c.status == 200) || c.status == 200 && b.body != c.body {
			t.Errorf("%s: %d, 下游收到 %d 次 %q", c.why, res.StatusCode, b.calls, b.body)
		}
	}
	if !strings.Contains(w.logs.String(), "admin") {
		t.Error("ScopesFor 返回了没登记的权限, 日志里没有写是哪个")
	}

	// 没有正文 (GET 开着听、DELETE 结束会话) 按 InitialScopes; ScopesFor 返回空的只要令牌有效
	get := func(token string) int {
		return call(token, "", func(r *http.Request) { r.Method, r.Body = http.MethodGet, http.NoBody }).StatusCode
	}
	if a, c := get(token), get(writer); a != 200 || c != 403 {
		t.Errorf("没有正文: 有 read 的 %d, 只有 write 的 %d", a, c)
	}
	if res := call(writer, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); res.StatusCode != 200 {
		t.Errorf("什么都不要的: %d", res.StatusCode)
	}
	// 令牌无效时不读正文
	if res := call(strings.Repeat("a", 64), strings.Repeat("x", 5000)); res.StatusCode != 401 {
		t.Errorf("令牌无效、正文又太长: %d, 应先看令牌", res.StatusCode)
	}

	// 没给 ScopesFor: 每次都要 InitialScopes, 正文照样限长
	b, call = w.protect(mcpaccess.ProtectOptions{MaxBodyBytes: 100})
	if a, c := call(token, listTools).StatusCode, call(writer, listTools).StatusCode; a != 200 || c != 403 {
		t.Errorf("没给 ScopesFor: %d, %d", a, c)
	}
	if call(token, strings.Repeat("x", 200)); len(b.body) > 100 {
		t.Errorf("下游读到了 %d 字节", len(b.body))
	}
}

func TestProtect_来源(t *testing.T) {
	w := newWorld(t, func(c *mcpaccess.Config) { c.Server.AllowedOrigins = []string{"https://inspector.example.test"} })
	b, call := w.protect(mcpaccess.ProtectOptions{ScopesFor: scopesFor})
	token := w.connect("alice", programURL, webCallback).AccessToken
	for origin, ok := range map[string]bool{
		"": true, "https://app.example.test": true, "https://inspector.example.test": true,
		"https://evil.example.test": false, "null": false, "http://app.example.test": false, "https://app.example.test:8443": false,
		"https://app.example.test.evil.example": false, "https://app.example.test/mcp": false,
	} {
		b.calls = 0
		for _, tok := range []string{token, ""} { // 来源不对的, 有没有令牌都一样
			res := call(tok, listTools, func(r *http.Request) {
				if origin != "" {
					r.Header.Set("Origin", origin)
				}
			})
			if want := map[bool]int{true: 200, false: 403}[ok]; tok != "" && res.StatusCode != want || !ok && res.StatusCode != 403 {
				t.Errorf("Origin %q (有令牌 %v): %d", origin, tok != "", res.StatusCode)
			}
		}
	}
	if b.calls = 0; call(token, listTools, func(r *http.Request) {
		r.Header.Add("Origin", "https://app.example.test")
		r.Header.Add("Origin", "https://evil.example.test")
	}).StatusCode != 403 {
		t.Error("两个 Origin 只看了第一个")
	}

	// 默认端口写不写都是同一个来源
	port := newWorld(t, func(c *mcpaccess.Config) { c.Server.URL = "https://App.example.test:443/mcp" })
	_, call = port.protect(mcpaccess.ProtectOptions{})
	if res := call("", listTools, func(r *http.Request) { r.Header.Set("Origin", "https://app.example.test") }); res.StatusCode != 401 {
		t.Errorf("默认端口: %d", res.StatusCode)
	}
	for _, bad := range []string{"https://a.example.test/", "https://a.example.test/x", "a.example.test", "*", "null", "", "https://A.example.test", "https://a.example.test:443"} {
		cfg := w.cfg
		cfg.Server.AllowedOrigins = []string{bad}
		if _, err := mcpaccess.NewMCPAccess(cfg); err == nil {
			t.Errorf("AllowedOrigins 收了 %q: 浏览器发来的来源永远不会是这样写的", bad)
		}
	}
}

// 没分权限: 连上了就是全部, 质询里也不写 scope。
func TestProtect_不分权限(t *testing.T) {
	w := newWorld(t, func(c *mcpaccess.Config) { c.Server.Scopes, c.Server.InitialScopes = nil, nil })
	b, call := w.protect(mcpaccess.ProtectOptions{})
	w.mustRefuse(b, call("", listTools), http.StatusUnauthorized, `Bearer resource_metadata="`+metadataURL+`"`, "没带令牌")
	if res := call(w.connect("alice", programURL, webCallback).AccessToken, toolCall("anything")); res.StatusCode != 200 || b.caller == nil {
		t.Errorf("连上了: %d", res.StatusCode)
	}
	if doc := w.resourceMetadata("/.well-known/oauth-protected-resource"); doc["scopes_supported"] != nil {
		t.Errorf("说明里写了没有的权限: %v", doc)
	}
}

func (w *world) resourceMetadata(path string) map[string]any {
	w.t.Helper()
	res := w.do(httptest.NewRequest(http.MethodGet, issuer+path, nil))
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		w.t.Fatalf("%s: %d %v", path, res.StatusCode, res.Header)
	}
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		w.t.Fatal(err)
	}
	return doc
}

func TestResourceMetadata(t *testing.T) {
	w := newWorld(t)
	want := map[string]any{"resource": serverURL, "resource_name": "示例应用", "authorization_servers": []any{issuer},
		"bearer_methods_supported": []any{"header"}, "scopes_supported": []any{"read"}}
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		if doc := w.resourceMetadata(path); !equalJSON(t, doc, want) {
			t.Errorf("%s: %v", path, doc)
		}
	}
	for path, status := range map[string]int{"/.well-known/oauth-protected-resource/other": 404, "/.well-known/oauth-protected-resource/mcp/": 404} {
		if res := w.do(httptest.NewRequest(http.MethodGet, issuer+path, nil)); res.StatusCode != status {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	// 网页里的程序带着自定义的头来取, 浏览器先问一次
	preflight := httptest.NewRequest(http.MethodOptions, metadataURL, nil)
	preflight.Header.Set("Origin", "https://inspector.example.test")
	preflight.Header.Set("Access-Control-Request-Method", "GET")
	preflight.Header.Set("Access-Control-Request-Headers", "mcp-protocol-version")
	if res := w.do(preflight); res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Access-Control-Allow-Headers") != "Authorization, *" {
		t.Errorf("预检: %d %v", res.StatusCode, res.Header)
	}
}

// 地址里的路径各种写法: 质询里写的地址, 就是真的取得到说明的地址。
func TestResourceMetadata_质询里的地址取得到(t *testing.T) {
	for server, wantPath := range map[string]string{
		"https://app.example.test/mcp":           "/.well-known/oauth-protected-resource/mcp",
		"https://app.example.test":               "/.well-known/oauth-protected-resource",
		"https://app.example.test/":              "/.well-known/oauth-protected-resource",
		"https://app.example.test/a/b/":          "/.well-known/oauth-protected-resource/a/b/",
		"https://app.example.test/%7Bx%7D/a%2Fb": "/.well-known/oauth-protected-resource/%7Bx%7D/a%2Fb",
		"https://mcp.example.test:8443/v1/mcp":   "/.well-known/oauth-protected-resource/v1/mcp",
	} {
		w := newWorld(t, func(c *mcpaccess.Config) { c.Server.URL = server })
		_, call := w.protect(mcpaccess.ProtectOptions{})
		challenge := call("", listTools).Header.Get("WWW-Authenticate")
		_, rest, _ := strings.Cut(challenge, `resource_metadata="`)
		address, _, _ := strings.Cut(rest, `"`)
		u, err := url.Parse(address)
		if s, _ := url.Parse(server); err != nil || u.Host != s.Host || u.EscapedPath() != wantPath {
			t.Errorf("%s: 质询里的地址是 %q", server, address)
			continue
		}
		if doc := w.resourceMetadata(u.EscapedPath()); doc["resource"] != server {
			t.Errorf("%s: %v", server, doc)
		}
	}
}

// 签发方与 MCP 地址不在同一个主机名时, 两边各挂各的。
func TestRegister_分开挂(t *testing.T) {
	w := newWorld(t, func(c *mcpaccess.Config) { c.Server.URL = "https://mcp.example.test/mcp" })
	issuerSide, serverSide := http.NewServeMux(), http.NewServeMux()
	w.m.RegisterIssuer(issuerSide)
	w.m.RegisterResourceMetadata(serverSide)
	for path, side := range map[string]*http.ServeMux{
		"/connect/authorize": issuerSide, "/connect/token": issuerSide, "/connect/revoke": issuerSide, "/.well-known/oauth-authorization-server": issuerSide,
		"/.well-known/oauth-protected-resource": serverSide, "/.well-known/oauth-protected-resource/mcp": serverSide,
	} {
		for _, mux := range []*http.ServeMux{issuerSide, serverSide} {
			method := http.MethodGet
			if strings.HasSuffix(path, "/token") || strings.HasSuffix(path, "/revoke") {
				method = http.MethodPost
			}
			if _, pattern := mux.Handler(httptest.NewRequest(method, path, nil)); (pattern != "") != (mux == side) {
				t.Errorf("%s 挂在了不该挂的一边, 或没挂: %q", path, pattern)
			}
		}
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(x) == string(y)
}
