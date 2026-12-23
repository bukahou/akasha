package mcpapp_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/mcpapp"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 黑盒测试: 应用这一侧只经 HTTP, 程序那一侧是官方开发包的客户端 (发现、授权、换令牌、续期、补要权限都由它做);
// 第三方登录走假上游, 程序的说明文件放在假的文档服务上。

const (
	webProgram   = "https://client.example.test/oauth/web"
	webCallback  = "https://client.example.test/callback"
	cliProgram   = "https://client.example.test/oauth/cli"
	cliCallback  = "http://localhost:53682/callback"
	upstreamName = "fake"
	password     = "a long enough password 1"
)

type testApp struct {
	t    *testing.T
	db   *sql.DB
	app  *mcpapp.App
	srv  *httptest.Server
	up   *fakeupstream.Server
	mail *mailbox
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	ctx := t.Context()
	ta := &testApp{t: t, db: dbtest.SQLite(t), up: fakeupstream.New(t), mail: &mailbox{arrived: make(chan messages.Message, 100)}}
	if err := sqlitedb.Migrate(ctx, ta.db, mcpapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	docs := clientmetatest.NewServer(t)
	docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		id := "https://" + r.Host + r.URL.Path
		doc := map[string]any{"client_id": id, "client_name": "Claude 助手", "redirect_uris": []string{webCallback},
			"grant_types": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_method": "none"}
		if id == cliProgram {
			doc["redirect_uris"] = []string{"http://localhost/callback"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
	trusted, err := clientmeta.ParseTrustedPrefixes([]string{"https://client.example.test/oauth/"})
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	ta.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(ta.srv.Close)
	ta.app, err = mcpapp.NewApp(ctx, mcpapp.Config{
		SignIn: signinapp.Config{BaseURL: ta.srv.URL, DB: ta.db, Secret: []byte(strings.Repeat("s", 32)), Mail: ta.mail,
			Upstreams: []federation.OIDCUpstream{{Name: upstreamName, IdentityKey: ta.up.URL, IssuerURL: ta.up.URL, ClientID: ta.up.ClientID, ClientSecret: ta.up.ClientSecret}},
			Password:  localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1}, Logger: slog.New(slog.DiscardHandler)},
		ConnectSecret: strings.Repeat("m", 32), TrustedPrograms: trusted,
		DocumentTransport: mcpaccess.DocumentTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = ta.app.Handler()
	discover, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := ta.app.SignIn().SocialLogin().DiscoverUpstream(discover, upstreamName); err != nil {
		t.Fatal(err)
	}
	return ta
}

type mailbox struct{ arrived chan messages.Message }

func (m *mailbox) SendMessage(_ context.Context, msg messages.Message) error {
	m.arrived <- msg
	return nil
}

// next 等到下一封带码的信。
func (m *mailbox) next(t *testing.T) messages.Message {
	t.Helper()
	for {
		select {
		case msg := <-m.arrived:
			if msg.Code != "" {
				return msg
			}
		case <-time.After(5 * time.Second):
			t.Fatal("等不到信")
		}
	}
}

// ---- 浏览器 ----

type browser struct {
	t      *testing.T
	ta     *testApp
	client *http.Client
	// signIn 被送到登录页时怎么登录: 交来登录页与它的 next, 返回登录完成的那个跳转
	signIn func(b *browser, loginPage, next string) page
	// decide 看过允许页之后点哪个 ("allow" / "deny"); 看到的允许页都记在 prompts 里
	decide  string
	prompts []string
}

type page struct {
	status   int
	location string
	body     string
	header   http.Header
}

func (ta *testApp) newBrowser(signIn func(b *browser, loginPage, next string) page) *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		ta.t.Fatal(err)
	}
	return &browser{t: ta.t, ta: ta, signIn: signIn, decide: "allow", client: &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) do(method, target string, form url.Values) page {
	b.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = b.ta.srv.URL + target
	}
	r, err := http.NewRequest(method, target, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := b.client.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return page{res.StatusCode, res.Header.Get("Location"), string(body), res.Header}
}

func (b *browser) get(target string) page { b.t.Helper(); return b.do(http.MethodGet, target, nil) }
func (b *browser) post(target string, form url.Values) page {
	b.t.Helper()
	return b.do(http.MethodPost, target, form)
}

func (p page) want(t *testing.T, status int, contains ...string) page {
	t.Helper()
	if p.status != status {
		t.Fatalf("期望 %d, 得到 %d (Location %q) %s", status, p.status, p.location, p.body)
	}
	for _, text := range contains {
		if !strings.Contains(p.body, text) {
			t.Errorf("页面上没有 %q: %s", text, p.body)
		}
	}
	return p
}

var hiddenRE = regexp.MustCompile(`name="(ticket|request)" value="([^"]*)"`)

// authorize 浏览器打开程序给的授权地址, 一直走到回到程序的回调地址为止 (不打开它)。
func (b *browser) authorize(target string) *url.URL {
	b.t.Helper()
	for range 10 {
		p := b.get(target)
		if p.status == http.StatusOK { // 允许页
			b.prompts = append(b.prompts, p.body)
			form := url.Values{"decision": {b.decide}}
			for _, m := range hiddenRE.FindAllStringSubmatch(p.body, -1) {
				form.Set(m[1], html.UnescapeString(m[2]))
			}
			p = b.post("/connect/confirm", form)
		}
		if p.status != http.StatusFound && p.status != http.StatusSeeOther {
			b.t.Fatalf("停在了 %s: %d %s", target, p.status, p.body)
		}
		u, err := url.Parse(p.location)
		if err != nil {
			b.t.Fatal(err)
		}
		if u.Path == "/login" {
			p = b.signIn(b, p.location, u.Query().Get("next"))
			p.want(b.t, p.status)
			u, _ = url.Parse(p.location)
		}
		if u.IsAbs() && !strings.HasPrefix(p.location, b.ta.srv.URL+"/") {
			return u
		}
		target = p.location
	}
	b.t.Fatal("一直在跳转")
	return nil
}

// register 注册一个本地账号, 返回登录着的浏览器, 与「在别的浏览器上用口令登录」的做法。
func (ta *testApp) register(name string) (*browser, account.UserID) {
	ta.t.Helper()
	b := ta.newBrowser(withPassword(name, password))
	form := url.Values{"username": {name}, "email": {name + "@example.test"}}
	b.post("/register/start", form).want(ta.t, http.StatusOK)
	form.Set("code", ta.mail.next(ta.t).Code)
	form.Set("password", password)
	b.post("/register/complete", form).want(ta.t, http.StatusSeeOther)
	return b, ta.userID("local", name+"@example.test")
}

func withPassword(name, password string) func(*browser, string, string) page {
	return func(b *browser, _, next string) page {
		return b.post("/login/password", url.Values{"identifier": {name}, "password": {password}, "next": {next}})
	}
}

var buttonRE = regexp.MustCompile(`href="(/auth/federation/` + upstreamName + `/start[^"]*)"`)

// withUpstream 在登录页上点第三方登录的按钮。
func withUpstream(user conformance.TestUser) func(*browser, string, string) page {
	return func(b *browser, loginPage, _ string) page {
		m := buttonRE.FindStringSubmatch(b.get(loginPage).want(b.t, http.StatusOK).body)
		if m == nil {
			b.t.Fatal("登录页上没有第三方登录的按钮")
		}
		away := b.get(html.UnescapeString(m[1])).want(b.t, http.StatusFound)
		u, err := url.Parse(away.location)
		if err != nil {
			b.t.Fatal(err)
		}
		b.ta.up.Approve(u.Query().Get("state"), user)
		return b.get(b.get(away.location).want(b.t, http.StatusFound).location)
	}
}

func (ta *testApp) userID(kind, email string) account.UserID {
	ta.t.Helper()
	var id string
	if err := ta.db.QueryRow(`SELECT id FROM app_users WHERE kind = ? AND email = ?`, kind, email).Scan(&id); err != nil {
		ta.t.Fatal(err)
	}
	return account.UserID(id)
}

func (ta *testApp) count(query string, args ...any) int {
	ta.t.Helper()
	var n int
	if err := ta.db.QueryRow(query, args...).Scan(&n); err != nil {
		ta.t.Fatal(err)
	}
	return n
}

// ---- 程序 ----

// seen 程序这一侧看到的一次 HTTP 往返。
type seen struct {
	path, challenge string
	status          int
}

// program 官方开发包的客户端, 记下它的每一次往返。
type program struct {
	t       *testing.T
	session *mcp.ClientSession
	oauth   *auth.AuthorizationCodeHandler
	mu      sync.Mutex
	trips   []seen
	// authorizations 走了几次授权
	authorizations int
	// expiring 换来的访问令牌都说成马上到期: 开发包下一次调用之前就要续期
	expiring bool
}

func (p *program) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if p.expiring && strings.HasSuffix(r.URL.Path, "/token") && res.StatusCode == http.StatusOK {
		body, err := io.ReadAll(res.Body)
		if err != nil {
			return nil, err
		}
		_ = res.Body.Close()
		body = bytes.Replace(body, []byte(`"expires_in":3600`), []byte(`"expires_in":1`), 1)
		res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trips = append(p.trips, seen{r.URL.Path, res.Header.Get("WWW-Authenticate"), res.StatusCode})
	return res, nil
}

func (p *program) take() []seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.trips
	p.trips = nil
	return out
}

// newProgram 一个程序, 授权时用 b 这个浏览器。
func (ta *testApp) newProgram(b *browser, clientID, callback string) *program {
	ta.t.Helper()
	p := &program{t: ta.t}
	var err error
	p.oauth, err = auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &auth.ClientIDMetadataDocumentConfig{URL: clientID},
		RedirectURL:                    callback, RequestRefreshToken: true, Client: &http.Client{Transport: p},
		AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			p.authorizations++
			back := b.authorize(args.URL)
			if !strings.HasPrefix(back.String(), callback+"?") {
				b.t.Fatalf("没有回到程序: %s", back)
			}
			q := back.Query()
			if q.Get("error") != "" {
				return nil, errors.New("授权没成: " + q.Get("error"))
			}
			return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	if err != nil {
		ta.t.Fatal(err)
	}
	return p
}

func (p *program) connect(ta *testApp) error {
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil)
	session, err := client.Connect(p.t.Context(), &mcp.StreamableClientTransport{Endpoint: ta.srv.URL + mcpapp.MCPPath, OAuthHandler: p.oauth,
		HTTPClient: &http.Client{Transport: p}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err == nil {
		p.session = session
		p.t.Cleanup(func() { _ = session.Close() })
	}
	return err
}

func (p *program) mustConnect(ta *testApp) *program {
	p.t.Helper()
	if err := p.connect(ta); err != nil {
		p.t.Fatalf("连接: %v", err)
	}
	return p
}

// call 调一个工具, 返回结果里的文字; 工具自己报的错以 isError 返回。
func (p *program) call(tool string, args map[string]any) (text string, isError bool, err error) {
	res, err := p.session.CallTool(p.t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return "", false, err
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	return text, res.IsError, nil
}

func (p *program) mustCall(tool string, args map[string]any) string {
	p.t.Helper()
	text, isError, err := p.call(tool, args)
	if err != nil || isError {
		p.t.Fatalf("%s: %v %v %q", tool, err, isError, text)
	}
	return text
}

// token 程序手里现在的访问令牌。
func (p *program) token() string {
	p.t.Helper()
	source, err := p.oauth.TokenSource(p.t.Context())
	if err != nil || source == nil {
		p.t.Fatal(source, err)
	}
	t, err := source.Token()
	if err != nil {
		p.t.Fatal(err)
	}
	return t.AccessToken
}

// status 拿一张令牌直接调一次 (绕开开发包的重试与重新授权), 返回状态码与质询。
func (ta *testApp) status(token, body string) (int, string) {
	ta.t.Helper()
	r, err := http.NewRequest(http.MethodPost, ta.srv.URL+mcpapp.MCPPath, strings.NewReader(body))
	if err != nil {
		ta.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		ta.t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode, res.Header.Get("WWW-Authenticate")
}

const listCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_notes","arguments":{}}}`
