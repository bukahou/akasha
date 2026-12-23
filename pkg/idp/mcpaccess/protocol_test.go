package mcpaccess_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
)

// 授权服务器的说明、resource、信任哪些程序、按网址认程序的规则 (draft-ietf-oauth-client-id-metadata-document)。

func (w *world) metadata() map[string]any {
	w.t.Helper()
	res := w.do(httptest.NewRequest(http.MethodGet, issuer+"/.well-known/oauth-authorization-server", nil))
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil || res.StatusCode != http.StatusOK {
		w.t.Fatalf("说明文件: %d (%v)", res.StatusCode, err)
	}
	return doc
}

func TestMetadata_只写真有的(t *testing.T) {
	want := map[string]any{
		"issuer": issuer, "authorization_endpoint": issuer + "/connect/authorize", "token_endpoint": issuer + "/connect/token",
		"revocation_endpoint": issuer + "/connect/revoke", "response_types_supported": []any{"code"}, "response_modes_supported": []any{"query"},
		"grant_types_supported": []any{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []any{"S256"},
		"token_endpoint_auth_methods_supported": []any{"none"}, "revocation_endpoint_auth_methods_supported": []any{"none"},
		"authorization_response_iss_parameter_supported": true, "scopes_supported": []any{"read", "write"},
		"client_id_metadata_document_supported": true,
	}
	if got := newWorld(t).metadata(); !reflect.DeepEqual(got, want) {
		t.Errorf("说明文件\n  得到 %v\n  期望 %v", got, want)
	}
	// 没列可信前缀: 不声明按网址认; 有固定名单: 认证方式多两种
	delete(want, "client_id_metadata_document_supported")
	want["token_endpoint_auth_methods_supported"] = []any{"client_secret_post", "client_secret_basic", "none"}
	want["revocation_endpoint_auth_methods_supported"] = want["token_endpoint_auth_methods_supported"]
	w := newWorld(t, func(c *mcpaccess.Config) { c.TrustedPrograms = clientmeta.TrustedPrefixes{}; c.Programs = listed{} })
	if got := w.metadata(); !reflect.DeepEqual(got, want) {
		t.Errorf("只有固定名单时\n  得到 %v\n  期望 %v", got, want)
	}
}

func TestRegister_没有OIDC的端点(t *testing.T) {
	w := newWorld(t)
	for _, path := range []string{"/.well-known/openid-configuration", "/connect/jwks", "/connect/userinfo", "/connect/end_session", "/jwks", "/authorize"} {
		if res := w.do(httptest.NewRequest(http.MethodGet, issuer+path, nil)); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d, 期望 404", path, res.StatusCode)
		}
	}
}

func TestAuthorize_resource必须带且逐字相同(t *testing.T) {
	w := newWorld(t)
	for name, value := range map[string]string{"没带": "", "多一个斜杠": serverURL + "/", "别的地址": "https://other.example.test/mcp", "大小写": strings.ToUpper(serverURL)} {
		_, loc := w.authorize(authorizeQuery(programURL, webCallback, "resource", value))
		if got := w.callbackParams(loc.String(), webCallback).Get("error"); got != "invalid_target" {
			t.Errorf("%s: %q", name, got)
		}
	}
	q := authorizeQuery(programURL, webCallback)
	q.Add("resource", "https://other.example.test/mcp")
	if _, loc := w.authorize(q); w.callbackParams(loc.String(), webCallback).Get("error") != "invalid_target" {
		t.Error("一次要两个资源")
	}
	// 换令牌时带了别的, 不消费授权码; 没带就是这一个
	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	target, _ := redirectOf(w.m.Allow(context.Background(), p.Ticket, "alice"))
	form := codeForm(programURL, webCallback, w.callbackParams(target, webCallback).Get("code"))
	form.Set("resource", serverURL+"/")
	if status, ts := w.post("/connect/token", form); status != http.StatusBadRequest || ts.Error != "invalid_target" {
		t.Errorf("换令牌带了别的 resource: %d %q", status, ts.Error)
	}
	form.Del("resource")
	if status, _ := w.post("/connect/token", form); status != http.StatusOK {
		t.Errorf("没带: %d", status)
	}
}

// OIDC 的参数在这里没有意义: id_token_hint 忽略 (没有签名密钥可验), 不出错。
func TestAuthorize_OIDC的参数忽略(t *testing.T) {
	w := newWorld(t)
	if p := w.prompt(authorizeQuery(programURL, webCallback, "id_token_hint", "x.y.z", "max_age", "0", "nonce", "n"), "alice"); p.Ticket == "" {
		t.Error("应照常问用户")
	}
}

func TestAuthorize_只信列出的程序(t *testing.T) {
	var shown []*mcpaccess.RequestFailure
	record := func(c *mcpaccess.Config) {
		c.RequestFailed = func(w http.ResponseWriter, _ *http.Request, f *mcpaccess.RequestFailure) {
			shown = append(shown, f)
			w.WriteHeader(f.Status)
		}
	}
	w := newWorld(t, record)
	for _, id := range []string{"https://evil.example.test/oauth/web", "https://client.example.test/oauth-evil/web", "https://client.example.test/other", "not-a-url"} {
		if res, _ := w.authorize(authorizeQuery(id, webCallback)); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %s", id, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if len(shown) != 4 || shown[0].Reason != mcpaccess.ReasonInvalidRequest || w.docs.Hits() != 0 {
		t.Errorf("应由应用说明, 且不去取那些网址: %d 次, 取了 %d 次", len(shown), w.docs.Hits())
	}
	// 回调地址不在说明文件里
	if res, _ := w.authorize(authorizeQuery(programURL, "https://client.example.test/callback2")); res.StatusCode != http.StatusBadRequest {
		t.Errorf("没登记的回调: %d", res.StatusCode)
	}
	// 零值: 一个都不信
	none := newWorld(t, func(c *mcpaccess.Config) { c.TrustedPrograms = clientmeta.TrustedPrefixes{} })
	res, _ := none.authorize(authorizeQuery(programURL, webCallback))
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusBadRequest || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("零值: %d %s", res.StatusCode, body)
	}
	if status, ts := none.post("/connect/token", refreshForm(programURL, strings.Repeat("a", 64))); status != http.StatusUnauthorized || ts.Error != "invalid_client" {
		t.Errorf("零值时换令牌: %d %q", status, ts.Error)
	}
}

// 程序的网址就是签发方或 MCP 地址自己: 不认 (§10.1)。
func TestAuthorize_程序的网址不能是自己(t *testing.T) {
	trusted, err := clientmeta.ParseTrustedPrefixes([]string{"https://app.example.test/", "https://client.example.test/oauth/"})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(c *mcpaccess.Config) { c.TrustedPrograms = trusted })
	if res, _ := w.authorize(authorizeQuery(serverURL, webCallback)); res.StatusCode != http.StatusBadRequest || w.docs.Hits() != 0 {
		t.Errorf("MCP 地址自己当程序: %d, 取了 %d 次", res.StatusCode, w.docs.Hits())
	}
	// 阳性对照: 同一个前缀下别的网址认
	if p := w.prompt(authorizeQuery("https://app.example.test/oauth/cli", webCallback), "alice"); p.Program.Name != "app.example.test" {
		t.Errorf("%+v", p.Program)
	}
}

// 公开程序带了客户端认证: 一律 invalid_client (§5)。
func TestToken_公开程序带了客户端认证要拒绝(t *testing.T) {
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	for name, edit := range map[string]func(url.Values, *http.Request){
		"client_secret":         func(f url.Values, _ *http.Request) { f.Set("client_secret", "x") },
		"client_assertion":      func(f url.Values, _ *http.Request) { f.Set("client_assertion", "x.y.z") },
		"client_assertion_type": func(f url.Values, _ *http.Request) { f.Set("client_assertion_type", "urn:example:jwt") },
		"Basic, 密码为空":           func(_ url.Values, r *http.Request) { r.SetBasicAuth(url.QueryEscape(programURL), "") },
	} {
		for path, form := range map[string]url.Values{"/connect/token": refreshForm(programURL, ts.RefreshToken),
			"/connect/revoke": {"client_id": {programURL}, "token": {ts.RefreshToken}}} {
			var basic func(*http.Request)
			if strings.HasPrefix(name, "Basic") {
				basic = func(r *http.Request) { edit(nil, r) }
			} else {
				edit(form, nil)
				basic = func(*http.Request) {}
			}
			if status, res := w.post(path, form, basic); status != http.StatusUnauthorized || res.Error != "invalid_client" {
				t.Errorf("%s 带 %s: %d %q", path, name, status, res.Error)
			}
		}
	}
	r := httptest.NewRequest(http.MethodPost, issuer+"/connect/token", nil)
	if got := w.do(r).Header.Get("WWW-Authenticate"); got != `Basic realm="`+issuer+`"` {
		t.Errorf("WWW-Authenticate = %q, realm 应是应用自己的签发方", got)
	}
	// 阳性对照: 不带的照常, 前面那些也没烧掉它
	if status, _ := w.refresh(programURL, ts.RefreshToken); status != http.StatusOK {
		t.Errorf("不带认证: %d", status)
	}
}

// 说明文件里写的是别的网址: 签给它的全部立即作废 (§6.1); 暂时取不到时不作废, 缓存着的接着用, 续期不受影响。
func TestProgram_说明文件变了(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.connect("alice", programURL, webCallback), w.connect("bob", programURL, webCallback)
	other := w.connect("alice", desktopURL, "http://localhost:1/callback")

	w.docs.Handle(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusBadGateway) })
	restarted := w.sharing(func(c *mcpaccess.Config) {}) // 重启: 缓存空了
	res, _ := restarted.authorize(authorizeQuery(programURL, webCallback))
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Location") != "" {
		t.Errorf("暂时取不到: %d", res.StatusCode)
	}
	restarted.mustCaller(alice.AccessToken)
	status, renewed := restarted.refresh(programURL, alice.RefreshToken)
	if status != http.StatusOK {
		t.Fatalf("对方的网站打不开时, 已连接的照样能续: %d", status)
	}
	if p := w.prompt(authorizeQuery(programURL, webCallback, "prompt", "consent"), "alice"); p.Ticket == "" {
		t.Error("缓存着的说明文件应接着用")
	}

	w.docs.ServeJSON(`{"client_id":"https://client.example.test/oauth/else","client_name":"x","redirect_uris":["`+webCallback+`"]}`, "")
	taken := w.sharing(func(c *mcpaccess.Config) {})
	if res, _ := taken.authorize(authorizeQuery(programURL, webCallback)); res.StatusCode != http.StatusBadRequest {
		t.Errorf("网址对不上: %d", res.StatusCode)
	}
	for name, token := range map[string]string{"alice": alice.AccessToken, "alice 续期后": renewed.AccessToken, "bob": bob.AccessToken} {
		taken.mustReject(token, mcpaccess.ErrInvalidToken, name)
	}
	if status, _ := taken.refresh(programURL, bob.RefreshToken); status != http.StatusBadRequest {
		t.Errorf("网址对不上之后还能续: %d", status)
	}
	taken.mustCaller(other.AccessToken) // 别的程序不受影响
}

// listed 固定名单里的一个带密钥的程序; SkipConsent 不起作用。
type listed struct{}

func (listed) FindByClientID(_ context.Context, id string) (*client.Client, error) {
	if id != "partner" {
		return nil, client.ErrClientNotFound
	}
	return &client.Client{ClientID: "partner", ClientType: client.TypeConfidential, Name: "合作方", SkipConsent: true, RedirectURIs: []string{webCallback},
		SecretHash: "sha256:2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"}, nil // "secret"
}

func TestFlow_固定名单里的程序也要问(t *testing.T) {
	w := newWorld(t, func(c *mcpaccess.Config) { c.Programs = listed{} })
	p := w.prompt(authorizeQuery("partner", webCallback), "alice")
	if p.Program != (mcpaccess.Program{ID: "partner", Name: "合作方"}) {
		t.Errorf("%+v", p.Program)
	}
	target, err := redirectOf(w.m.Allow(context.Background(), p.Ticket, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	form := codeForm("partner", webCallback, w.callbackParams(target, webCallback).Get("code"))
	if status, _ := w.post("/connect/token", form); status != http.StatusUnauthorized {
		t.Errorf("没带密钥: %d", status)
	}
	form.Set("client_secret", "secret")
	status, ts := w.post("/connect/token", form)
	if status != http.StatusOK {
		t.Fatalf("带对密钥: %d %q", status, ts.Error)
	}
	if c := w.mustCaller(ts.AccessToken); c.Program.Name != "合作方" {
		t.Errorf("%+v", c)
	}
	// 同一份装配里按网址认的照常
	w.connect("alice", programURL, webCallback)
	if list, _ := w.m.Connections(context.Background(), "alice"); len(list) != 2 {
		t.Errorf("两个程序: %+v", list)
	}
}

func TestNewMCPAccess_配置不对(t *testing.T) {
	good := newWorld(t).cfg
	for name, edit := range map[string]func(*mcpaccess.Config){
		"Issuer 带路径":    func(c *mcpaccess.Config) { c.Issuer = "https://app.example.test/x" },
		"Issuer 末尾带斜杠":  func(c *mcpaccess.Config) { c.Issuer += "/" },
		"Issuer 用 http": func(c *mcpaccess.Config) { c.Issuer = "http://app.example.test" },
		"Mount 不以斜杠开头":  func(c *mcpaccess.Config) { c.Mount = "connect" },
		"Mount 太长":      func(c *mcpaccess.Config) { c.Mount = "/" + strings.Repeat("m", 3000) },
		"Secret 太短":     func(c *mcpaccess.Config) { c.Secret = strings.Repeat("s", 31) },
		"没有 Accounts":   func(c *mcpaccess.Config) { c.Accounts = nil },
		"没有 Records":    func(c *mcpaccess.Config) { c.Records = nil },
		"没有允许页":         func(c *mcpaccess.Config) { c.RequestPage = nil },
		"URL 用 http":    func(c *mcpaccess.Config) { c.Server.URL = "http://app.example.test/mcp" },
		"URL 带查询串":      func(c *mcpaccess.Config) { c.Server.URL += "?a=b" },
		"没有名字":          func(c *mcpaccess.Config) { c.Server.Name = " " },
		"没说第一次给哪几种":     func(c *mcpaccess.Config) { c.Server.InitialScopes = nil },
		"第一次给的没登记":      func(c *mcpaccess.Config) { c.Server.InitialScopes = []string{"admin"} },
		"权限重名":          func(c *mcpaccess.Config) { c.Server.Scopes = append(slices.Clone(c.Server.Scopes), c.Server.Scopes[0]) },
		"访问令牌太短":        func(c *mcpaccess.Config) { c.Lifetimes.AccessToken = 1 },
		"一次允许短于闲置":      func(c *mcpaccess.Config) { c.Lifetimes.Connection = c.Lifetimes.Idle + 3600e9 },
		"宽限太长":          func(c *mcpaccess.Config) { c.Lifetimes.RefreshReuse = 3600e9 },
		"又开又关":          func(c *mcpaccess.Config) { c.Lifetimes.RefreshReuse, c.Lifetimes.NoRefreshReuse = 5e9, true },
	} {
		cfg := good
		edit(&cfg)
		if m, err := mcpaccess.NewMCPAccess(cfg); err == nil || m != nil {
			t.Errorf("%s: 应报错", name)
		}
	}
	local := good
	local.Issuer, local.Server.URL = "http://localhost:8080", "http://localhost:8080/mcp"
	if _, err := mcpaccess.NewMCPAccess(local); err != nil {
		t.Errorf("本机可以用 http: %v", err)
	}
}

// 存不下停车的请求: 送回程序说服务器出错, 不留在白页上。
func TestAuthorize_存不下请求(t *testing.T) {
	w := newWorld(t)
	broken := w.sharing(func(c *mcpaccess.Config) { c.Records = noParking{w.records} })
	if _, loc := broken.authorize(authorizeQuery(programURL, webCallback)); w.callbackParams(loc.String(), webCallback).Get("error") != "server_error" {
		t.Errorf("%s", loc)
	}
}

var errNoParking = errors.New("写不进去")
