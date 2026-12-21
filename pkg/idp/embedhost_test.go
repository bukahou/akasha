package idp_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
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
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// TestConformance_内置宿主 ⭐ 黑盒套件对着「内置」形的宿主跑: 一个假的应用把库嵌在自己的服务里 ——
// 端点挂在 /oauth 下; 应用有自己的登录状态 (会话 cookie), 用户经上游登录进应用 (库构造的上游,
// 成功后交给应用建会话); 停车的授权请求交给应用的页面, 应用确认身份后调 ContinueAuthorize; 同意界面由
// 应用自己画, 用户决定后调 ApproveConsent / DenyConsent; 「已授权的应用」也由应用画。账号模型故意与
// akasha 不同: 内存存储、字符串用户编号、没有用户名, 上游身份键沿用上游的 issuer 网址。
func TestConformance_内置宿主(t *testing.T) {
	h := startEmbeddedHost(t)
	conformance.Run(t, h.target)
	t.Run("内置_事件", h.checkEvents)
	t.Run("内置_路径前缀", h.checkMount)
	t.Run("内置_句柄与同意凭证", h.checkHandles)
	t.Run("内置_停用的用户续跑回投access_denied", h.checkDisabledContinue)
	t.Run("内置_停用的用户在同意界面拒绝", h.checkDisabledDenyConsent)
	t.Run("内置_准入不准与停用分开", h.checkNotAdmitted)
	t.Run("内置_最长请求的上游往返", h.checkLongestRoundTrip)
	t.Run("内置_登出钩子", h.checkEndSession)
	t.Run("内置_max_age", h.checkMaxAge)
	t.Run("内置_amr", h.checkAMR)
}

const (
	embedMount        = "/oauth"
	embedCookiePrefix = "app_fed_"
	embedUpstream     = "fake"
	embedResourceTTL  = 15 * time.Minute
	embedScope        = "embedded.read"
	embedMetaPrefix   = "https://client.example.test/oauth/"
	// notAdmittedPrefix 上游编号以它开头的新身份, 账号策略不准建号
	notAdmittedPrefix = "not-admitted-"
)

// embeddedHost 内置形的宿主: 库 + 一个假应用。
type embeddedHost struct {
	target   conformance.Target
	engine   *idp.Engine
	upstream *fakeupstream.Server
	accounts *account.MemoryStore
	issuer   string
	// identityKey 上游身份键 (上游的 issuer 网址)
	identityKey string

	mu       sync.Mutex
	sessions map[string]*appSession
	events   []audit.Event
	// failures 应用收到的上游登录失败
	failures []federation.UpstreamFailure
	// endSessions 应用的登出钩子收到的; endSessionMode 测试让它 panic ("panic") 或出错 ("error")
	endSessions    []idp.EndSessionRequest
	endSessionMode string
	// internal 登录过的账号的内部稳定键 (事件里绝不能出现)
	internal []string
	// links / reauths 应用收到的绑定、上游再认证结果; signIns 上游登录成功的次数 (绑定往返不该调到它)
	links   []idp.LinkResult
	reauths []idp.ReauthResult
	signIns int
	// passwords 有本地口令的账号 (本地账号模块的替身: AccountPolicy.Local.SignInMethods 数它); notices 收到的通知
	passwords map[account.UserID]bool
	notices   []account.MethodChange
	// records 协议状态 (也是墓碑); failStep 注销时让这一步失败 (account.DeletionStep 的值; 空 = 不出错);
	// revoked 上游撤销收到的身份
	records  *store.Memory
	failStep string
	revoked  [][]account.FederatedIdentity
}

// appSession 应用自己的登录状态。
type appSession struct {
	userID account.UserID
	at     time.Time
	csrf   string
}

// configure 可选: 装配之前改配置 (换掉宿主的某个钩子之类)。
func startEmbeddedHost(t *testing.T, configure ...func(h *embeddedHost, c *idp.Config)) *embeddedHost {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + srv.Listener.Addr().String()
	upstream := fakeupstream.New(t)
	docs := clientmetatest.NewServer(t)
	docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  "https://client.example.test" + r.URL.Path,
			"client_name":                "Embedded Metadata Client",
			"redirect_uris":              []string{"http://localhost/callback"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_method": "none",
		})
	})

	target := conformance.Target{
		Issuer: issuer,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
		Login: conformance.ClientFixture{ID: "app-login", Secret: "login+secret/" + rand.Text() + ":=",
			RedirectURI: "https://login.example.test/cb", PostLogoutRedirectURI: "https://login.example.test/logged-out"},
		OtherLogin: conformance.ClientFixture{ID: "app-other-login", Secret: rand.Text(), RedirectURI: "https://other.example.test/cb"},
		ThirdParty: conformance.ClientFixture{ID: "app-third-party", Secret: rand.Text(), RedirectURI: "https://third.example.test/cb"},
		Public:     conformance.ClientFixture{ID: "app-public", RedirectURI: "http://127.0.0.1:53682/callback"},
		Resource:   conformance.ResourceFixture{URI: "https://app.example.test/mcp", Scope: embedScope, AccessTokenTTL: embedResourceTTL},
		MetadataClient: &conformance.MetadataClientFixture{
			ClientID:          embedMetaPrefix + "embedded",
			UntrustedClientID: "https://client.example.test/untrusted/embedded",
			RedirectURI:       "http://localhost:53682/callback",
		},
	}
	clients, resources := embeddedRegistries(t, target)
	prefixes, err := clientmeta.ParseTrustedPrefixes([]string{embedMetaPrefix})
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h := &embeddedHost{
		target: target, upstream: upstream, accounts: account.NewMemoryStore(), issuer: issuer,
		identityKey: upstream.URL, sessions: map[string]*appSession{}, passwords: map[account.UserID]bool{},
		records: store.NewMemory(),
	}
	cfg := idp.Config{
		Issuer:     issuer,
		Mount:      embedMount,
		SigningKey: key,
		Secret:     rand.Text() + rand.Text(),
		Accounts:   h.accounts,
		// 这个应用不用用户名; 上游编号以 notAdmittedPrefix 开头的新身份不准建号; 本地口令的条数由测试给 (h.passwords)
		AccountPolicy: account.Policy{Username: account.NoUsername, Admit: func(_ context.Context, id account.UpstreamIdentity) bool {
			return !strings.HasPrefix(id.Subject, notAdmittedPrefix)
		}, Local: account.LocalAccountHooks{SignInMethods: h.passwordCount, MethodsChanged: h.methodsChanged, EraseLocalData: h.eraseLocal}},
		Records:                  h.records,
		Clients:                  clients,
		TrustedClientURLPrefixes: prefixes,
		ClientMetadataTransport:  idp.ClientMetadataTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
		Resources:                resources,
		Upstreams: []federation.OIDCUpstream{{
			Name: embedUpstream, IdentityKey: upstream.URL, IssuerURL: upstream.URL,
			ClientID: upstream.ClientID, ClientSecret: upstream.ClientSecret, CookiePrefix: embedCookiePrefix,
		}},
		Identities: h.accounts,
		Tombstones: h.records,
		Deletion:   idp.DeletionConfig{Eraser: faultyEraser{h}, Grants: faultyGrants{h}, RevokeUpstream: h.revokeUpstream},
		SignIn: idp.SignIn{
			ResumeURL:      func(next string) string { return "/app/continue?next=" + url.QueryEscape(next) },
			AfterUpstream:  h.afterUpstream,
			UpstreamFailed: h.upstreamFailed,
			EndSession:     h.endSession,
			SessionUser:    h.sessionUser,
			AfterLink:      h.afterLink,
			AfterReauth:    h.afterReauth,
		},
		TTL: op.TTLConfig{IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 24 * time.Hour,
			AuthCode: time.Minute, RefreshMaxLifetime: 48 * time.Hour},
		DefaultLocale: "en",
		Events:        h.recordEvent,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, f := range configure {
		f(h, &cfg)
	}
	engine, err := idp.NewEngine(cfg)
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	h.engine = engine
	if err := engine.DiscoverUpstream(t.Context(), embedUpstream); err != nil {
		t.Fatalf("取上游的发现文档: %v", err)
	}

	mux := http.NewServeMux()
	engine.Register(mux)
	mux.HandleFunc("GET /app/login", h.login)
	mux.HandleFunc("GET /app/continue", h.continueAuthorize)
	mux.HandleFunc("POST /app/consent", h.decideConsent)
	mux.HandleFunc("GET /app/apps", h.showApps)
	mux.HandleFunc("POST /app/apps/revoke", h.revokeApp)
	mux.HandleFunc("POST /app/link", h.beginIntent)
	mux.HandleFunc("POST /app/reauth", h.beginIntent)
	srv.Config.Handler = mux
	srv.Start()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { engine.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	h.target.SignIn = h.signIn
	h.target.Consent = h.consentOnPage
	h.target.RevokeConsent = h.revokeConsent
	h.target.InternalIDs = h.internalIDs
	h.target.DisableUser = h.disableUser
	return h
}

// embeddedRegistries 客户端名单与资源登记 (与 akasha 相同的文件格式与校验)。
func embeddedRegistries(t *testing.T, target conformance.Target) (*client.Registry, *resource.Registry) {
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
	yaml := "clients:\n" + confidential(target.Login, "App Login", true) + confidential(target.OtherLogin, "App Other Login", true) +
		confidential(target.ThirdParty, "App Third Party", false) +
		fmt.Sprintf("  - client_id: %s\n    client_type: public\n    name: App Public\n    redirect_uris: [\"http://127.0.0.1/callback\"]\n", target.Public.ID)
	clientsFile := filepath.Join(dir, "clients.yaml")
	writeTestFile(t, clientsFile, yaml)
	clients, err := client.NewRegistryFromFile(clientsFile)
	if err != nil {
		t.Fatalf("客户端名单: %v\n%s", err, yaml)
	}
	resourcesFile := filepath.Join(dir, "resources.yaml")
	writeTestFile(t, resourcesFile, fmt.Sprintf("resources:\n  - resource: %s\n    name: App API\n    sector: %s\n    access_token_ttl: %s\n    scopes:\n      - name: %s\n",
		target.Resource.URI, target.Login.ID, embedResourceTTL, embedScope))
	resources, err := resource.NewRegistryFromFile(resourcesFile, resource.LoadOptions{
		IsClient:  func(id string) bool { _, err := clients.FindByClientID(context.Background(), id); return err == nil },
		Languages: []string{"en"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return clients, resources
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ---- 假应用 ----

const sessionCookie = "app_session"

func (h *embeddedHost) session(r *http.Request) *appSession {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[c.Value]
}

// login 应用的登录页: 这里只有「用上游登录」一种方式, 直接送去库的上游登录入口。
func (h *embeddedHost) login(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, h.engine.UpstreamStartURL(embedUpstream, r.URL.Query().Get("return")), http.StatusFound)
}

// afterUpstream 上游登录成功: 建应用自己的会话, 回到 next。
func (h *embeddedHost) afterUpstream(w http.ResponseWriter, r *http.Request, user *account.User, next string) {
	id := rand.Text()
	h.mu.Lock()
	h.sessions[id] = &appSession{userID: user.ID, at: time.Now(), csrf: rand.Text()}
	h.internal = append(h.internal, user.InternalID)
	h.signIns++
	h.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if next == "" {
		next = "/app/apps"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// upstreamFailed 上游登录没成功: 这次登录是为了一次授权的 (库认出了句柄), 且原因是账号停用或不准建号,
// 就把拒绝回投给客户端; 否则显示应用自己的错误页。
func (h *embeddedHost) upstreamFailed(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
	h.mu.Lock()
	h.failures = append(h.failures, f)
	h.mu.Unlock()
	desc := map[string]string{
		federation.ReasonBanned:      "the account is disabled",
		federation.ReasonNotAdmitted: "the account is not permitted to sign in",
	}[f.Reason]
	if f.Handle != "" && desc != "" {
		target, err := h.engine.DenyAuthorize(r.Context(), f.Handle, "access_denied", desc)
		if err == nil {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}
	http.Error(w, "app: sign-in failed: "+f.Reason, http.StatusBadRequest)
}

// continueAuthorize 应用的「继续授权」页: 没登录先登录; 登录了就交给库续跑。
func (h *embeddedHost) continueAuthorize(w http.ResponseWriter, r *http.Request) {
	handle := r.URL.Query().Get("next")
	sess := h.session(r)
	if sess == nil {
		http.Redirect(w, r, "/app/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	res, err := h.engine.ContinueAuthorize(r.Context(), handle, idp.Authenticated{UserID: sess.userID, At: sess.at})
	h.respond(w, r, sess, res, err)
}

func (h *embeddedHost) respond(w http.ResponseWriter, r *http.Request, sess *appSession, res *idp.AuthorizeResult, err error) {
	var pe *idp.ParkedError
	switch {
	case errors.Is(err, idp.ErrReauthenticate):
		http.Redirect(w, r, "/app/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
	case errors.As(err, &pe):
		http.Error(w, "app: the authorization request cannot continue: "+pe.Error(), http.StatusBadRequest)
	case err != nil:
		http.Error(w, "app: "+err.Error(), http.StatusBadRequest)
	case res.RedirectURL != "":
		http.Redirect(w, r, res.RedirectURL, http.StatusFound)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = consentPage.Execute(w, map[string]any{"P": res.Consent, "CSRF": sess.csrf})
	}
}

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><title>app consent</title>
<p>{{.P.ClientName}} {{.P.ResourceName}}{{range .P.Scopes}} {{.Name}}{{end}}</p>
<form method="post" action="/app/consent"><input type="hidden" name="ticket" value="{{.P.Ticket}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="allow">allow</button><button name="decision" value="deny">deny</button></form>`))

// decideConsent 同意界面的提交: 应用自己挡跨站 (会话里的令牌), 再交给库。
func (h *embeddedHost) decideConsent(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil || r.PostFormValue("csrf") != sess.csrf {
		http.Error(w, "app: forbidden", http.StatusForbidden)
		return
	}
	who := idp.Authenticated{UserID: sess.userID, At: sess.at}
	var target string
	var err error
	if r.PostFormValue("decision") == "allow" {
		target, err = h.engine.ApproveConsent(r.Context(), r.PostFormValue("ticket"), who)
	} else {
		target, err = h.engine.DenyConsent(r.Context(), r.PostFormValue("ticket"), who)
	}
	if err != nil {
		http.Error(w, "app: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

var appsPage = template.Must(template.New("apps").Parse(`<!doctype html><title>app apps</title>
{{range .Apps}}<form method="post" action="/app/apps/revoke"><input type="hidden" name="client_id" value="{{.ClientID}}"><input type="hidden" name="resource" value="{{.Resource}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>revoke</button></form>
{{end}}`))

func (h *embeddedHost) showApps(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		http.Redirect(w, r, "/app/login?return=/app/apps", http.StatusFound)
		return
	}
	apps, err := h.engine.AuthorizedApps(r.Context(), sess.userID)
	if err != nil {
		http.Error(w, "app: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = appsPage.Execute(w, map[string]any{"Apps": apps, "CSRF": sess.csrf})
}

func (h *embeddedHost) revokeApp(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil || r.PostFormValue("csrf") != sess.csrf {
		http.Error(w, "app: forbidden", http.StatusForbidden)
		return
	}
	if err := h.engine.RevokeAuthorization(r.Context(), sess.userID, r.PostFormValue("client_id"), r.PostFormValue("resource")); err != nil {
		http.Error(w, "app: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/app/apps?revoked=1", http.StatusSeeOther)
}

// endSession 应用的登出钩子: id_token_hint 认出的就是当前会话的用户时结束会话 (清 cookie); 认不出不动会话
// (任何网页都能让浏览器打开 /end_session)。
func (h *embeddedHost) endSession(w http.ResponseWriter, r *http.Request, s idp.EndSessionRequest) error {
	h.mu.Lock()
	h.endSessions = append(h.endSessions, s)
	mode := h.endSessionMode
	h.mu.Unlock()
	switch mode {
	case "panic":
		panic("app logout broke")
	case "error":
		// 想改响应: 库不让 (只收 Set-Cookie)
		w.Header().Set("Location", "https://evil.example.test/")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("app error"))
		return errors.New("app logout failed")
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if sess := h.sessions[c.Value]; sess != nil && s.UserID != "" && sess.userID == s.UserID {
		delete(h.sessions, c.Value)
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	}
	return nil
}

func (h *embeddedHost) recordEvent(_ context.Context, e audit.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, e)
}

// ---- 套件的钩子 ----

// signIn 应用的登录页 → 库的上游登录入口 → 假上游 (这一趟登录 user) → 库的上游回调 → 应用建会话。
// 返回应用建好会话之后的跳转 (回到续跑页)。
func (h *embeddedHost) signIn(t *testing.T, b *conformance.Browser, login *http.Response, user conformance.TestUser) *http.Response {
	t.Helper()
	resume := conformance.MustLocation(t, login)
	if resume.Path != "/app/continue" || resume.Query().Get("next") == "" {
		t.Fatalf("授权请求停车之后到了 %s, 期望应用的续跑页", resume)
	}
	return h.signInVia(t, b, resume.RequestURI(), user)
}

func (h *embeddedHost) signInVia(t *testing.T, b *conformance.Browser, returnTo string, user conformance.TestUser) *http.Response {
	t.Helper()
	start := conformance.MustLocation(t, b.Get(t, h.issuer+"/app/login?return="+url.QueryEscape(returnTo)))
	if start.Path != embedMount+"/federation/"+embedUpstream+"/start" {
		t.Fatalf("应用的登录页跳到了 %s, 期望库的上游登录入口 (在 %s 下)", start, embedMount)
	}
	begin := b.Get(t, h.issuer+start.RequestURI())
	for _, c := range begin.Cookies() {
		if !strings.HasPrefix(c.Name, embedCookiePrefix) || c.Path != embedMount+"/federation/" {
			t.Errorf("上游往返的 cookie: 名字 %q, Path %q; 期望 %s 开头、Path %s/federation/", c.Name, c.Path, embedCookiePrefix, embedMount)
		}
	}
	toUpstream := conformance.MustLocation(t, begin)
	if !strings.HasPrefix(toUpstream.String(), h.upstream.URL+"/") {
		t.Fatalf("上游登录入口跳到了 %s", toUpstream)
	}
	if got := toUpstream.Query().Get("redirect_uri"); got != h.issuer+embedMount+"/federation/"+embedUpstream+"/callback" {
		t.Errorf("给上游的回调地址 %s, 期望由 issuer 与前缀推出", got)
	}
	h.upstream.Approve(toUpstream.Query().Get("state"), user)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	return b.Get(t, back.String())
}

// consentOnPage 在应用画的同意界面上点允许或拒绝。
func (h *embeddedHost) consentOnPage(t *testing.T, b *conformance.Browser, page *http.Response, allow bool) *http.Response {
	t.Helper()
	body := conformance.Body(t, page)
	fields := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(body, -1) {
		fields.Set(m[1], htmlUnescape(m[2]))
	}
	if page.Request.URL.Path != "/app/continue" || fields.Get("ticket") == "" {
		t.Fatalf("%s 不是应用的同意界面: %s", page.Request.URL, body)
	}
	fields.Set("decision", map[bool]string{true: "allow", false: "deny"}[allow])
	return b.PostForm(t, h.issuer+"/app/consent", fields)
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)">`)

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'", "&#43;", "+").Replace(s)
}

// revokeConsent 应用画的「已授权的应用」页: 经应用登录 → 在 (clientID, resource) 那一行点撤销。
func (h *embeddedHost) revokeConsent(t *testing.T, b *conformance.Browser, user conformance.TestUser, clientID, resource string) {
	t.Helper()
	resp := h.signInVia(t, b, "/app/apps", user)
	page := b.Get(t, h.issuer+conformance.MustLocation(t, resp).RequestURI())
	body := conformance.Body(t, page)
	for _, form := range strings.Split(body, "<form")[1:] {
		fields := url.Values{}
		for _, m := range hiddenInput.FindAllStringSubmatch(form, -1) {
			fields.Set(m[1], htmlUnescape(m[2]))
		}
		if fields.Get("client_id") == clientID && fields.Get("resource") == resource {
			done := conformance.MustLocation(t, b.PostForm(t, h.issuer+"/app/apps/revoke", fields))
			if done.Query().Get("revoked") != "1" {
				t.Fatalf("撤销之后跳到了 %s", done)
			}
			return
		}
	}
	t.Fatalf("应用的「已授权的应用」页上没有 (%s, %q): %s", clientID, resource, body)
}

// userOf 测试用户在应用里的账号。
func (h *embeddedHost) userOf(t *testing.T, user conformance.TestUser) *account.User {
	t.Helper()
	fi, err := h.accounts.GetIdentity(context.Background(), h.identityKey, user.Key)
	if err != nil || fi == nil {
		t.Fatalf("查不到测试用户 %s 的关联: %v", user.Key, err)
	}
	u, err := h.accounts.GetUserByID(context.Background(), fi.UserID)
	if err != nil || u == nil {
		t.Fatalf("查不到测试用户 %s 的账号: %v", user.Key, err)
	}
	return u
}

func (h *embeddedHost) internalIDs(t *testing.T, user conformance.TestUser) []string {
	u := h.userOf(t, user)
	return []string{string(u.ID), u.InternalID}
}

func (h *embeddedHost) disableUser(t *testing.T, user conformance.TestUser) {
	if err := h.accounts.SetEnabled(h.userOf(t, user).ID, false); err != nil {
		t.Fatal(err)
	}
}
