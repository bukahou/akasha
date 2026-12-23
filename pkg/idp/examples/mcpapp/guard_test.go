package mcpapp_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/mcpaccess"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/mcpapp"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 工具动手之前自己再查一次: 外面那一层没挡住 (这里故意不给 ScopesFor) 时, 没有权限的照样写不进去。
func TestTools_自己再查一次权限(t *testing.T) {
	ta := newTestApp(t)
	b, id := ta.register("alice")
	token := ta.newProgram(b, webProgram, webCallback).mustConnect(ta).token() // 只有 read
	call := func(h http.Handler, token string) string {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"x"}}}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body, _ := io.ReadAll(w.Result().Body)
		return string(body)
	}
	for why, got := range map[string]string{
		"外面只查了读":  call(ta.app.Access().Protect(ta.app.MCPServer(), mcpaccess.ProtectOptions{}), token),
		"外面根本没有包": call(ta.app.MCPServer(), ""),
	} {
		if !strings.Contains(got, `"isError":true`) || !strings.Contains(got, "没有这个权限") {
			t.Errorf("%s: %s", why, got)
		}
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_notes WHERE user_id = ?`, string(id)); n != 0 {
		t.Errorf("写进去了 %d 条", n)
	}
}

// 头说的是读, 正文是改: 按正文, 旧版协议的请求也一样。
func TestProtect_头与正文不一致(t *testing.T) {
	ta := newTestApp(t)
	b, id := ta.register("alice")
	token := ta.newProgram(b, webProgram, webCallback).mustConnect(ta).token()
	for _, version := range []string{"", "2025-06-18", "2025-11-25", "2026-07-28"} {
		r, err := http.NewRequest(http.MethodPost, ta.srv.URL+mcpapp.MCPPath, strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"x"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"Mcp-Method": "tools/call", "Mcp-Name": "list_notes", "Mcp-Protocol-Version": version} {
			if value != "" {
				r.Header.Set(name, value)
			}
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("版本 %q: %d", version, res.StatusCode)
		}
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_notes WHERE user_id = ?`, string(id)); n != 0 {
		t.Errorf("写进去了 %d 条", n)
	}
}

// 允许页: 不许被嵌进别的网站; 不带 form-action (提交之后要跳去程序的回调地址); 跨站提交拒绝。
func TestAllowPage(t *testing.T) {
	ta := newTestApp(t)
	b, _ := ta.register("alice")
	p := ta.newProgram(b, cliProgram, cliCallback)
	b.decide = "deny"
	if err := p.connect(ta); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("点了拒绝: %v", err)
	}
	page{status: 200, body: b.prompts[0]}.want(t, 200, "结果会交给这台电脑上的一个程序", "只有刚刚是你自己在这台电脑上发起连接的")
	b.get("/account/programs").want(t, 200, "没有程序连着这个账号")

	b.decide, b.prompts = "allow", nil // 被拒绝之后开发包换旧版协议又来过一次, 不计
	p.mustConnect(ta)
	// 回调到本机的每次都问
	ta.newProgram(b, cliProgram, cliCallback).mustConnect(ta)
	if len(b.prompts) != 2 {
		t.Errorf("回调到本机的连了两次, 问了 %d 次", len(b.prompts))
	}

	authorize := "/connect/authorize?" + url.Values{"response_type": {"code"}, "client_id": {webProgram}, "redirect_uri": {webCallback},
		"resource": {ta.srv.URL + "/mcp"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}, "scope": {"read"}}.Encode()
	allow := b.get(b.get(authorize).want(t, http.StatusFound).location).want(t, http.StatusOK)
	csp := allow.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "form-action") || allow.header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("允许页的响应头: %v", allow.header)
	}
	form := url.Values{"decision": {"allow"}, "ticket": {hiddenRE.FindStringSubmatch(allow.body)[2]}}
	r, err := http.NewRequest(http.MethodPost, ta.srv.URL+"/connect/confirm", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := b.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("跨站提交: %d", res.StatusCode)
	}

	// 过期或编出来的: 请用户回到程序里重来
	b.get("/connect/confirm?request="+strings.Repeat("a", 64)).want(t, http.StatusBadRequest, "这次连接已经过期")
	b.post("/connect/confirm", url.Values{"decision": {"allow"}, "ticket": {"x"}}).want(t, http.StatusBadRequest, "这次连接已经过期")
	// 不信任的程序
	b.get("/connect/authorize?"+url.Values{"client_id": {"https://evil.example.test/x"}, "response_type": {"code"}}.Encode()).want(t, http.StatusBadRequest, "连不上这个程序")
}

// 没配第三方登录的上游: 登录页只有本地注册, 其余照常。
func TestNoUpstream_只有本地注册(t *testing.T) {
	db := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(t.Context(), db, mcpapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	app, err := mcpapp.NewApp(t.Context(), mcpapp.Config{ConnectSecret: strings.Repeat("m", 32), SignIn: signinapp.Config{
		BaseURL: "http://localhost:8765", DB: db, Secret: []byte(strings.Repeat("s", 32)), Mail: &mailbox{}, Logger: slog.New(slog.DiscardHandler)}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Contains(body, "federation") || strings.Contains(body, "第三方") || !strings.Contains(body, "/register") {
		t.Errorf("登录页: %d %s", w.Code, body)
	}
}

// 正文压缩过的看不懂, 拒绝 (不能放过去让下游解开); 分块传来的照常按内容核对。
func TestProtect_压缩与分块的正文(t *testing.T) {
	ta := newTestApp(t)
	b, id := ta.register("alice")
	token := ta.newProgram(b, webProgram, webCallback).mustConnect(ta).token()
	const addCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"x"}}}`
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write([]byte(addCall)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		body     io.Reader
		encoding string
		want     int
	}{
		"压缩的":    {&packed, "gzip", http.StatusBadRequest},
		"分块, 要写": {io.MultiReader(strings.NewReader(addCall[:40]), strings.NewReader(addCall[40:])), "", http.StatusForbidden},
		"分块, 只读": {io.MultiReader(strings.NewReader(listCall[:40]), strings.NewReader(listCall[40:])), "", http.StatusOK},
	} {
		r, err := http.NewRequest(http.MethodPost, ta.srv.URL+mcpapp.MCPPath, c.body) // MultiReader 没有长度: 分块传
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if c.encoding != "" {
			r.Header.Set("Content-Encoding", c.encoding)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("%s: %d, 期望 %d", name, res.StatusCode, c.want)
		}
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_notes WHERE user_id = ?`, string(id)); n != 0 {
		t.Errorf("写进去了 %d 条", n)
	}
}

// 网页里的程序从别的网站来换令牌: 不能被登录那一半的跨站防护拦下 (拦下的回应没有跨源的头, 网页也读不到为什么)。
func TestRoutes_网页里的程序换令牌(t *testing.T) {
	ta := newTestApp(t)
	r := httptest.NewRequest(http.MethodPost, "/connect/token", strings.NewReader("grant_type=refresh_token&refresh_token=x&client_id=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://inspector.example.test")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	ta.app.Handler().ServeHTTP(w, r)
	if w.Code == http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(w.Body.String(), "invalid_") {
		t.Errorf("%d %v %s, 期望令牌端点自己的错误", w.Code, w.Header(), w.Body.String())
	}
}
