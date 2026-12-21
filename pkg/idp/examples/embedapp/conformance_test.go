package embedapp_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"

	"github.com/bukahou/akasha/pkg/idp/examples/embedapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// TestConformance_示例内置应用 ⭐ 黑盒套件对着示例应用跑: SQLite 上的 sqlstore、应用自己的成员表
// (UUID 编号、没有用户名、三种状态)、端点在 /oauth 下、应用自己的会话与页面。另有几项只有内置形才有的自查。
func TestConformance_示例内置应用(t *testing.T) {
	h := startHost(t)
	conformance.Run(t, h.target)
	t.Run("内置_事件与日志", h.checkEventsAndLogs)
	t.Run("内置_路径前缀", h.checkMount)
	t.Run("内置_同意凭证只给本人", h.checkTicketOwner)
	t.Run("内置_停用的成员续跑回投access_denied", h.checkSuspendedContinue)
	t.Run("内置_max_age", h.checkMaxAge)
	t.Run("内置_签名私钥重启后读回同一把", h.checkKeyPersisted)
}

const (
	upstreamName  = "fake"
	resourceTTL   = 15 * time.Minute
	resourceScope = "notes.read"
	metaPrefix    = "https://client.example.test/oauth/"
)

type host struct {
	target   conformance.Target
	app      *embedapp.App
	upstream *fakeupstream.Server
	issuer   string
	dbPath   string
	db       *sql.DB // 第一次装配时打开的连接 (自查直接读应用的表)
	cfg      embedapp.Config
	logs     *logCapture
	// password 测试用户用邮箱与口令登录 (经本地账号模块), 不经上游; byKey 测试用户的 Key → 成员
	password bool
	byKey    map[string]account.UserID
}

func startHost(t *testing.T) *host {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + srv.Listener.Addr().String()
	upstream := fakeupstream.New(t)
	docs := clientmetatest.NewServer(t)
	docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  "https://client.example.test" + r.URL.Path,
			"client_name":                "Example Metadata Client",
			"redirect_uris":              []string{"http://localhost/callback"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_method": "none",
		})
	})
	target := conformance.Target{
		Issuer: issuer,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
		Login: conformance.ClientFixture{ID: "notes-web", Secret: "web+secret/" + rand.Text() + ":=",
			RedirectURI: "https://notes.example.test/cb", PostLogoutRedirectURI: "https://notes.example.test/logged-out"},
		OtherLogin: conformance.ClientFixture{ID: "notes-admin", Secret: rand.Text(), RedirectURI: "https://admin.example.test/cb"},
		ThirdParty: conformance.ClientFixture{ID: "partner-tool", Secret: rand.Text(), RedirectURI: "https://partner.example.test/cb"},
		Public:     conformance.ClientFixture{ID: "notes-cli", RedirectURI: "http://127.0.0.1:53682/callback"},
		Resource:   conformance.ResourceFixture{URI: "https://notes.example.test/mcp", Scope: resourceScope, AccessTokenTTL: resourceTTL},
		MetadataClient: &conformance.MetadataClientFixture{
			ClientID:          metaPrefix + "example",
			UntrustedClientID: "https://client.example.test/untrusted/example",
			RedirectURI:       "http://localhost:53682/callback",
		},
	}
	clients, resources := registries(t, target)
	prefixes, err := clientmeta.ParseTrustedPrefixes([]string{metaPrefix})
	if err != nil {
		t.Fatal(err)
	}
	h := &host{target: target, upstream: upstream, issuer: issuer, dbPath: filepath.Join(t.TempDir(), "app.db"), logs: &logCapture{}}
	h.cfg = embedapp.Config{
		Issuer: issuer,
		Secret: rand.Text() + rand.Text(),
		Upstream: federation.OIDCUpstream{Name: upstreamName, IdentityKey: upstream.URL, IssuerURL: upstream.URL,
			ClientID: upstream.ClientID, ClientSecret: upstream.ClientSecret},
		Clients:                  clients,
		Resources:                resources,
		TrustedClientURLPrefixes: prefixes,
		ClientMetadataTransport:  idp.ClientMetadataTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
		TTL: op.TTLConfig{IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 24 * time.Hour,
			AuthCode: time.Minute, RefreshMaxLifetime: 48 * time.Hour},
		Logger: slog.New(h.logs),
	}
	h.app = h.newApp(t)
	srv.Config.Handler = h.app.Handler()
	srv.Start()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.app.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	if err := h.app.Engine().DiscoverUpstream(t.Context(), upstreamName); err != nil {
		t.Fatalf("取上游的发现文档: %v", err)
	}

	h.target.SignIn = h.signIn
	h.target.Consent = h.consentOnPage
	h.target.RevokeConsent = h.revokeConsent
	h.target.InternalIDs = h.internalIDs
	h.target.DisableUser = h.disableUser
	return h
}

// newApp 打开 (或重新打开) 同一个库文件, 执行迁移, 装配应用。
func (h *host) newApp(t *testing.T) *embedapp.App {
	t.Helper()
	db, err := sqlitedb.Open(t.Context(), h.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := sqlitedb.Migrate(t.Context(), db, embedapp.Migrations()); err != nil {
		t.Fatalf("迁移: %v", err)
	}
	if h.db == nil {
		h.db = db
	}
	cfg := h.cfg
	cfg.DB = db
	app, err := embedapp.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	return app
}

// registries 客户端名单与资源登记 (与 akasha 相同的文件格式与校验)。
func registries(t *testing.T, target conformance.Target) (*client.Registry, *resource.Registry) {
	t.Helper()
	dir := t.TempDir()
	confidential := func(c conformance.ClientFixture, name string, skip bool) string {
		s := fmt.Sprintf("  - client_id: %s\n    client_type: confidential\n    secret_hash: %q\n    name: %s\n    redirect_uris: [%q]\n    skip_consent: %v\n",
			c.ID, client.SHA256SecretHash(c.Secret), name, c.RedirectURI, skip)
		if c.PostLogoutRedirectURI != "" {
			s += fmt.Sprintf("    post_logout_redirect_uris: [%q]\n", c.PostLogoutRedirectURI)
		}
		return s
	}
	clientsYAML := "clients:\n" + confidential(target.Login, "Notes Web", true) + confidential(target.OtherLogin, "Notes Admin", true) +
		confidential(target.ThirdParty, "Partner Tool", false) +
		fmt.Sprintf("  - client_id: %s\n    client_type: public\n    name: Notes CLI\n    redirect_uris: [\"http://127.0.0.1/callback\"]\n", target.Public.ID)
	clientsFile := filepath.Join(dir, "clients.yaml")
	writeFile(t, clientsFile, clientsYAML)
	clients, err := client.NewRegistryFromFile(clientsFile)
	if err != nil {
		t.Fatalf("客户端名单: %v\n%s", err, clientsYAML)
	}
	resourcesFile := filepath.Join(dir, "resources.yaml")
	writeFile(t, resourcesFile, fmt.Sprintf("resources:\n  - resource: %s\n    name: Notes API\n    sector: %s\n    access_token_ttl: %s\n    scopes:\n      - name: %s\n        description:\n          en: Read your notes\n",
		target.Resource.URI, target.Login.ID, resourceTTL, resourceScope))
	resources, err := resource.NewRegistryFromFile(resourcesFile, resource.LoadOptions{
		IsClient:  func(id string) bool { _, err := clients.FindByClientID(context.Background(), id); return err == nil },
		Languages: []string{"en"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return clients, resources
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ---- 套件的钩子 ----

// signIn 授权请求停车到应用的「继续授权」页 → 没登录 → 应用的登录页 → 上游 → 回到「继续授权」页。
func (h *host) signIn(t *testing.T, b *conformance.Browser, login *http.Response, user conformance.TestUser) *http.Response {
	t.Helper()
	resume := conformance.MustLocation(t, login)
	if resume.Path != "/authorize/continue" || resume.Query().Get("next") == "" {
		t.Fatalf("授权请求停车之后到了 %s, 期望应用的「继续授权」页", resume)
	}
	toLogin := conformance.MustLocation(t, b.Get(t, h.issuer+resume.RequestURI()))
	if toLogin.Path != "/login" {
		t.Fatalf("没登录时「继续授权」页跳到了 %s, 期望应用的登录页", toLogin)
	}
	return h.signInVia(t, b, toLogin.RequestURI(), user)
}

// signInVia 从应用的登录页 (loginURI 带 return) 经上游登录; 返回上游回调之后的响应 (回到 return)。
func (h *host) signInVia(t *testing.T, b *conformance.Browser, loginURI string, user conformance.TestUser) *http.Response {
	t.Helper()
	if h.password {
		return h.passwordSignInVia(t, b, loginURI, user)
	}
	page := conformance.Body(t, b.Get(t, h.issuer+loginURI))
	m := upstreamLink.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("应用的登录页上没有「用上游登录」: %s", page)
	}
	start, err := url.Parse(htmlUnescape(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if start.Path != embedapp.Mount+"/federation/"+upstreamName+"/start" {
		t.Fatalf("应用的登录页跳到了 %s, 期望身份内核的上游登录入口 (在 %s 下)", start, embedapp.Mount)
	}
	toUpstream := conformance.MustLocation(t, b.Get(t, h.issuer+start.RequestURI()))
	if !strings.HasPrefix(toUpstream.String(), h.upstream.URL+"/") {
		t.Fatalf("上游登录入口跳到了 %s", toUpstream)
	}
	h.upstream.Approve(toUpstream.Query().Get("state"), user)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	return b.Get(t, back.String())
}

// upstreamLink 登录页上「用上游登录」的链接。
var upstreamLink = regexp.MustCompile(`<a href="([^"]+)">用上游登录</a>`)

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)">`)

func formFields(html string) url.Values {
	fields := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(html, -1) {
		fields.Set(m[1], htmlUnescape(m[2]))
	}
	return fields
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'", "&#43;", "+").Replace(s)
}

// consentOnPage 在应用画的同意界面上点允许或拒绝。
func (h *host) consentOnPage(t *testing.T, b *conformance.Browser, page *http.Response, allow bool) *http.Response {
	t.Helper()
	body := conformance.Body(t, page)
	fields := formFields(body)
	if page.Request.URL.Path != "/authorize/continue" || fields.Get("ticket") == "" || fields.Get("csrf") == "" {
		t.Fatalf("%s 不是应用的同意界面: %s", page.Request.URL, body)
	}
	fields.Set("decision", map[bool]string{true: "allow", false: "deny"}[allow])
	return b.PostForm(t, h.issuer+"/authorize/consent", fields)
}

// revokeConsent 经应用登录 → 「已授权的应用」页 → 在 (clientID, resource) 那一行点撤销。
func (h *host) revokeConsent(t *testing.T, b *conformance.Browser, user conformance.TestUser, clientID, resource string) {
	t.Helper()
	resp := h.signInVia(t, b, "/login?return="+url.QueryEscape("/account/apps"), user)
	page := b.Get(t, h.issuer+conformance.MustLocation(t, resp).RequestURI())
	body := conformance.Body(t, page)
	for _, form := range strings.Split(body, "<form")[1:] {
		fields := formFields(form)
		if fields.Get("client_id") == clientID && fields.Get("resource") == resource {
			done := conformance.MustLocation(t, b.PostForm(t, h.issuer+"/account/apps/revoke", fields))
			if done.Query().Get("revoked") != "1" {
				t.Fatalf("撤销之后跳到了 %s", done)
			}
			return
		}
	}
	t.Fatalf("「已授权的应用」页上没有 (%s, %q): %s", clientID, resource, body)
}

// memberOf 测试用户在应用里的成员。
func (h *host) memberOf(t *testing.T, user conformance.TestUser) *account.User {
	t.Helper()
	members := h.app.Members()
	if h.password {
		u, err := members.GetUserByID(context.Background(), h.byKey[user.Key])
		if err != nil || u == nil {
			t.Fatalf("查不到测试用户 %s 的成员: %v", user.Key, err)
		}
		return u
	}
	fi, err := members.GetIdentity(context.Background(), h.upstream.URL, user.Key)
	if err != nil || fi == nil {
		t.Fatalf("查不到测试用户 %s 的登录方式: %v", user.Key, err)
	}
	u, err := members.GetUserByID(context.Background(), fi.UserID)
	if err != nil || u == nil {
		t.Fatalf("查不到测试用户 %s 的成员: %v", user.Key, err)
	}
	return u
}

func (h *host) internalIDs(t *testing.T, user conformance.TestUser) []string {
	u := h.memberOf(t, user)
	return []string{string(u.ID), u.InternalID}
}

func (h *host) disableUser(t *testing.T, user conformance.TestUser) {
	if err := h.app.Members().SetState(context.Background(), h.memberOf(t, user).ID, embedapp.StateSuspended); err != nil {
		t.Fatal(err)
	}
}

// ---- 日志 ----

// logCapture 记下应用的全部日志 (应用的事件通知也写在这里)。
type logCapture struct {
	mu      sync.Mutex
	records []capturedLog
}

type capturedLog struct {
	msg   string
	attrs map[string]string
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	rec := capturedLog{msg: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool { rec.attrs[a.Key] = a.Value.String(); return true })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, rec)
	return nil
}
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

func (c *logCapture) snapshot() []capturedLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]capturedLog(nil), c.records...)
}
