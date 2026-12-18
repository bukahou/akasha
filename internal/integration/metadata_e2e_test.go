package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// 按网址认的客户端, 端到端: 进程内起 akasha (真实的协议核心、同意页、签名密钥与数据库), 客户端的
// 说明文档放在本地的假文档服务上 (clientmetatest)。client_id 是落在可信前缀下的网址, 回调登记成
// 不带端口的 http://localhost/callback, 实际回调带随机端口 —— 与本机命令行里的 MCP 客户端同形。

const metaDocPrefix = "https://client.example.test/oauth/"

type metaEnv struct {
	*e2eEnv
	docs    *clientmetatest.Server
	handler atomic.Value // http.Handler: 换掉它 = 进程重启 (缓存清空)
	build   func(prefixes clientmeta.TrustedPrefixes) http.Handler
	limiter *countingLimiter
	logs    *syncBuffer
}

// syncBuffer 并发安全的日志缓冲 (服务端的 goroutine 在写, 测试在读)。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// countingLimiter 记下被问过的 key, 一律放行。
type countingLimiter struct {
	mu   sync.Mutex
	keys map[string]int
}

func (l *countingLimiter) Take(_ context.Context, key string) ratelimit.Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[key]++
	return ratelimit.Decision{Allowed: true}
}

func (l *countingLimiter) count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.keys[key]
}

// newMetaEnv prefixes 为空 = 功能关着。
func newMetaEnv(t *testing.T, prefixes ...string) *metaEnv {
	t.Helper()
	ctx := context.Background()
	db := storagetest.Open(t)
	tag := fmt.Sprintf("e2e-meta-%d", time.Now().UnixNano())
	signer, verifier, keySet := newInteropKeys(t, db)
	accountRepo := storage.NewAccountStore(db)
	user, err := account.NewService(accountRepo).ResolveUpstreamIdentity(ctx, account.UpstreamIdentity{
		Provider: "e2e", Subject: tag, Email: tag + "@example.test", EmailVerified: true, Name: "E2E Meta",
	})
	if err != nil {
		t.Fatalf("建测试用户失败: %v", err)
	}
	base := &e2eEnv{
		clientID: metaDocPrefix + tag, sector: tag + "-login", resource: "https://" + tag + ".example.test/mcp",
		redirect: "http://localhost:53682/callback", user: user,
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM federated_identities WHERE provider = ? AND subject = ?", "e2e", tag)
		db.Exec("DELETE FROM users WHERE id = ?", user.ID)
		db.Exec("DELETE FROM consents WHERE user_id = ?", user.ID)
		for _, table := range []string{"auth_codes", "refresh_tokens", "pairwise_subs"} {
			db.Exec("DELETE FROM "+table+" WHERE client_id IN (?, ?)", base.clientID, base.sector)
		}
	})
	base.consentDB = func(userID account.UserID) (active, revoked int64) {
		db.Raw("SELECT COUNT(*) FROM consents WHERE user_id = ? AND revoked_at IS NULL", userID).Scan(&active)
		db.Raw("SELECT COUNT(*) FROM consents WHERE user_id = ? AND revoked_at IS NOT NULL", userID).Scan(&revoked)
		return
	}
	// 固定名单里只有应用自己的登录客户端 (资源的 sector); MCP 客户端靠网址认
	reg := metaClients(t, base.sector)
	resources := e2eResources(t, base, reg)
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	errorPages, err := consent.NewNoticePages(bundle)
	if err != nil {
		t.Fatal(err)
	}

	env := &metaEnv{e2eEnv: base, docs: clientmetatest.NewServer(t), limiter: &countingLimiter{keys: map[string]int{}}, logs: &syncBuffer{}}
	// 文档服务: 按请求的路径回一份 client_id 与之相同的文档
	env.docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"client_id":%q,"client_name":"E2E Metadata Client","redirect_uris":["http://localhost/callback"],`+
			`"grant_types":["authorization_code","refresh_token"],"token_endpoint_auth_method":"none"}`,
			"https://client.example.test"+r.URL.Path)
	})

	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(env.logs, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	srv := httptest.NewUnstartedServer(nil)
	base.issuer = "http://" + srv.Listener.Addr().String()
	repo := storage.NewGrantStore(db)
	svc := op.NewService(repo, repo, signer, accountRepo, base.issuer, e2eSalt, op.TTLConfig{
		IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 720 * time.Hour, AuthCode: time.Minute,
		RefreshMaxLifetime: 90 * 24 * time.Hour,
	})
	gate, err := consent.NewGate(storage.NewConsentStore(db), e2eSalt, false)
	if err != nil {
		t.Fatal(err)
	}
	// 与 main 相同的装配 (newClientDirectories): 前信道 = 名单 + 按网址认, 后信道 = 名单 + 不取文档的视图
	env.build = func(prefixes clientmeta.TrustedPrefixes) http.Handler {
		var front, back client.Directory = reg, reg
		if prefixes.Enabled() {
			byURL, err := clientmeta.NewDirectory(clientmeta.Options{
				Prefixes: prefixes, SourceKey: server.SourceKeyFromContext, Dial: env.docs.Dial, RootCAs: env.docs.RootCAs(),
			})
			if err != nil {
				t.Fatal(err)
			}
			front, back = client.Chain{reg, byURL}, client.Chain{reg, byURL.Offline()}
		}
		opHandler := newOPHandler(t, op.HandlerDeps{
			Login:   loginLinks(),
			Service: svc, Clients: front, BackChannelClients: back, ClientMetadataDocuments: prefixes.Enabled(),
			Pages: errorPages, Resources: resources, JWKS: keySet, Verifier: verifier,
			Consent: gate, Issuer: base.issuer, UILocales: bundle.Supported(), ClientLimiter: env.limiter,
		})
		consentHandler, err := consent.NewHandler(consent.Deps{
			Login: consentLoginLinks(),
			Gate:  gate, Bundle: bundle, Lookup: opHandler, Grants: repo, PairwiseSalt: e2eSalt,
			OP: consent.OPBridge{Describe: opHandler.DescribeAuthorize, Approve: opHandler.ApproveAuthorize, Deny: opHandler.DenyAuthorize},
		})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		opHandler.Register(mux)
		consentHandler.Register(mux)
		mux.HandleFunc("GET /test/upstream-done", func(w http.ResponseWriter, r *http.Request) {
			opHandler.CompleteAuthorize(w, r, r.URL.Query().Get("next"), user.ID)
		})
		mux.HandleFunc("GET /test/account-signin", func(w http.ResponseWriter, r *http.Request) {
			consentHandler.CompleteSignIn(w, r, consent.AccountPageNext, user.ID)
		})
		mux.HandleFunc("GET /test/login-name", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(opHandler.ClientNameFromNext(r.Context(), r.URL.Query().Get("next"))))
		})
		return server.Wrap(mux, server.Options{})
	}
	tp, err := clientmeta.ParseTrustedPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	env.handler.Store(env.build(tp))
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.handler.Load().(http.Handler).ServeHTTP(w, r)
	})
	srv.Start()
	t.Cleanup(srv.Close)
	base.srv = srv
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return env
}

// restart 换一套新装配 (按网址认的缓存清空), 等于进程重启。
func (e *metaEnv) restart(t *testing.T, prefixes ...string) {
	t.Helper()
	tp, err := clientmeta.ParseTrustedPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	e.handler.Store(e.build(tp))
}

func (e *metaEnv) authorizeQuery(verifier string, extra url.Values) url.Values {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {e.clientID}, "redirect_uri": {e.redirect},
		"state": {"meta-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "resource": {e.resource}, "scope": {"e2e.read"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// TestMetadataClientE2E ⭐ 按网址认的公开客户端带 resource: 授权 → 取文档 → 登录 → 同意 → 换令牌 →
// 刷新 → (进程内缓存清空, 文档服务也挂了) 再刷新 → 撤销。访问令牌按资源服务器的做法只用 /jwks 离线验。
func TestMetadataClientE2E(t *testing.T) {
	env := newMetaEnv(t, metaDocPrefix)

	var meta map[string]any
	if err := json.Unmarshal([]byte(bodyOf(t, env.get(t, "/.well-known/oauth-authorization-server"))), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["client_id_metadata_document_supported"] != true {
		t.Errorf("开着按网址认, 发现文档却没声明: %v", meta["client_id_metadata_document_supported"])
	}
	assertMetaHasNone(t, meta)

	const verifier = "meta-verifier-0123456789-0123456789-0123456789"
	login := mustLocation(t, env.get(t, "/authorize?"+env.authorizeQuery(verifier, nil).Encode()), "/authorize")
	if login.Path != "/login" {
		t.Fatalf("/authorize 没去登录: %s", login)
	}
	if env.docs.Hits() != 1 {
		t.Errorf("取文档 %d 次, 期望 1", env.docs.Hits())
	}
	// 登录页上的「继续前往」: 网址的主机, 不是对方自称的名字, 也不再取文档
	if name := bodyOf(t, env.get(t, "/test/login-name?next="+url.QueryEscape(login.Query().Get("next")))); name != "client.example.test" {
		t.Errorf("登录页上的客户端名 = %q", name)
	}
	toConsent := mustLocation(t, env.get(t, "/test/upstream-done?next="+url.QueryEscape(login.Query().Get("next"))), "上游登录之后")
	if toConsent.Path != "/consent" {
		t.Fatalf("按网址认的客户端没去同意页: %s", toConsent)
	}
	page := env.get(t, toConsent.RequestURI())
	html := bodyOf(t, page)
	for _, want := range []string{
		"A client from <strong>client.example.test</strong> wants to access <strong>E2E API</strong>",
		"It calls itself “E2E Metadata Client”", "has not been verified", "localhost:53682",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("同意页缺 %q:\n%s", want, html)
		}
	}
	if env.docs.Hits() != 1 {
		t.Errorf("同意页又去取了文档 (共 %d 次)", env.docs.Hits())
	}
	csrf, ticket := e2eCSRF.FindStringSubmatch(html), e2eTicket.FindStringSubmatch(html)
	if csrf == nil || ticket == nil {
		t.Fatalf("同意页没有表单字段")
	}
	cb := mustLocation(t, env.post(t, "/consent", url.Values{"ticket": {ticket[1]}, "csrf": {csrf[1]}, "decision": {"allow"}}), "点允许")
	if cb.Scheme+"://"+cb.Host+cb.Path != env.redirect || cb.Query().Get("iss") != env.issuer {
		t.Fatalf("回调不对: %s", cb)
	}
	code := cb.Query().Get("code")

	hitsBeforeToken := env.docs.Hits()
	resp, ts := env.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {env.redirect},
	})
	if resp.StatusCode != http.StatusOK || ts.AccessToken == "" || ts.RefreshToken == "" || ts.IDToken != "" {
		t.Fatalf("兑换: %d %+v", resp.StatusCode, ts)
	}
	claims := env.verifyAsResourceServer(t, ts.AccessToken)
	if claims["azp"] != env.clientID {
		t.Errorf("azp = %v", claims["azp"])
	}
	resp, refreshed := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ts.RefreshToken}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("刷新: %d", resp.StatusCode)
	}
	env.verifyAsResourceServer(t, refreshed.AccessToken)

	// 进程重启 (缓存全空), 而且对方的文档服务挂了: 已经发出去的 refresh 照样能刷新
	env.restart(t, metaDocPrefix)
	env.docs.Handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	resp, again := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.RefreshToken}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("重启之后刷新: %d %s", resp.StatusCode, bodyOf(t, resp))
	}
	env.verifyAsResourceServer(t, again.AccessToken)
	if env.docs.Hits() != hitsBeforeToken {
		t.Errorf("换令牌或刷新时去取了文档 (%d → %d)", hitsBeforeToken, env.docs.Hits())
	}
	// 登录页上的名字与登出: 同样不取文档; 按网址认的客户端没有登出回跳地址, 不跳
	if name := bodyOf(t, env.get(t, "/test/login-name?next="+url.QueryEscape(login.Query().Get("next")))); name != "client.example.test" {
		t.Errorf("重启之后登录页上的客户端名 = %q", name)
	}
	logout := env.get(t, "/end_session?"+url.Values{"client_id": {env.clientID}, "post_logout_redirect_uri": {"http://localhost/callback"}}.Encode())
	if logout.StatusCode != http.StatusOK || logout.Header.Get("Location") != "" {
		t.Errorf("按网址认的客户端的登出: %d %q", logout.StatusCode, logout.Header.Get("Location"))
	}
	if env.docs.Hits() != hitsBeforeToken {
		t.Errorf("登录页的名字或登出去取了文档 (%d → %d)", hitsBeforeToken, env.docs.Hits())
	}
	// 按 client_id 的限流表里没有按网址认的客户端
	if n := env.limiter.count(env.clientID); n != 0 {
		t.Errorf("按网址认的客户端进了按 client_id 的限流表 (%d 次)", n)
	}

	// 「已授权的应用」页: 名字是网址的主机, 不取文档
	mustLocation(t, env.get(t, "/test/account-signin"), "登录已授权的应用页")
	apps := bodyOf(t, env.get(t, "/account/authorized-apps"))
	if !strings.Contains(apps, "client.example.test") || !strings.Contains(apps, "E2E API") {
		t.Errorf("已授权的应用页: %s", apps)
	}

	// 撤销 (RFC 7009), 之后不能再刷新
	if r := env.post(t, "/revoke", url.Values{"token": {again.RefreshToken}, "client_id": {env.clientID}}); r.StatusCode != http.StatusOK {
		t.Fatalf("撤销接口返回 %d", r.StatusCode)
	}
	if r, _ := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {again.RefreshToken}}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("撤销后刷新返回 %d, 期望 400", r.StatusCode)
	}
	if env.docs.Hits() != hitsBeforeToken {
		t.Errorf("撤销或已授权的应用页去取了文档")
	}

	// 部署者删掉了前缀: 这个客户端的 refresh 下次刷新即 invalid_client
	env.restart(t)
	if r, _ := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"anything"}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("前缀删掉之后, 按网址认的客户端仍被认: %d", r.StatusCode)
	}
}

func assertMetaHasNone(t *testing.T, meta map[string]any) {
	t.Helper()
	methods, _ := meta["token_endpoint_auth_methods_supported"].([]any)
	for _, m := range methods {
		if m == "none" {
			return
		}
	}
	t.Error("发现文档的 token_endpoint_auth_methods_supported 没有 none (按网址认的客户端只能用它)")
}

// TestMetadataClient_功能关着 ⭐ 没列前缀时: 网址当 client_id 与任何没登记的 client_id 一样被拒,
// 不向外取任何东西; 发现文档逐字节与开功能之前相同 (见 TestDiscovery_默认逐字节不变)。
func TestMetadataClient_功能关着(t *testing.T) {
	env := newMetaEnv(t)
	const verifier = "meta-verifier-0123456789-0123456789-0123456789"
	byURL := env.get(t, "/authorize?"+env.authorizeQuery(verifier, nil).Encode())
	unknown := env.get(t, "/authorize?"+env.authorizeQuery(verifier, url.Values{"client_id": {"no-such-client"}}).Encode())
	a, b := bodyOf(t, byURL), bodyOf(t, unknown)
	if byURL.StatusCode != http.StatusBadRequest || byURL.StatusCode != unknown.StatusCode || a != b || byURL.Header.Get("Location") != "" {
		t.Errorf("网址 client_id: %d %q; 没登记的: %d %q", byURL.StatusCode, a, unknown.StatusCode, b)
	}
	if r := env.post(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {env.clientID}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("/token 返回 %d, 期望 401 invalid_client", r.StatusCode)
	}
	if r := env.post(t, "/revoke", url.Values{"token": {"x"}, "client_id": {env.clientID}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("/revoke 返回 %d, 期望 401 invalid_client", r.StatusCode)
	}
	if env.docs.Hits() != 0 {
		t.Errorf("功能关着时向外取了文档 (%d 次)", env.docs.Hits())
	}
	var meta map[string]any
	_ = json.Unmarshal([]byte(bodyOf(t, env.get(t, "/.well-known/openid-configuration"))), &meta)
	if _, ok := meta["client_id_metadata_document_supported"]; ok {
		t.Error("功能关着时发现文档声明了按网址认")
	}
}

// TestMetadataClient_取不到文档 ⭐ 在本站显示错误页 (三种语言), 不回跳 —— 即使回调地址看起来没问题;
// 暂时性的失败 503, 其余 400; 留痕。
func TestMetadataClient_取不到文档(t *testing.T) {
	env := newMetaEnv(t, metaDocPrefix)
	const verifier = "meta-verifier-0123456789-0123456789-0123456789"
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		status  int
		reason  string
	}{
		{"404", http.NotFound, http.StatusBadRequest, "status"},
		{"503", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, http.StatusServiceUnavailable, "status"},
		{"client_id 不同", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"client_id":"https://client.example.test/oauth/other","client_name":"x","redirect_uris":["http://localhost/callback"]}`))
		}, http.StatusBadRequest, "client_id_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env.docs.Handle(tc.handler)
			id := fmt.Sprintf("%sfail-%d", metaDocPrefix, time.Now().UnixNano())
			q := env.authorizeQuery(verifier, url.Values{"client_id": {id}})
			resp := env.get(t, "/authorize?"+q.Encode())
			html := bodyOf(t, resp)
			if resp.StatusCode != tc.status || resp.Header.Get("Location") != "" {
				t.Errorf("返回 %d (Location %q), 期望 %d 且不跳转", resp.StatusCode, resp.Header.Get("Location"), tc.status)
			}
			if !strings.Contains(html, "could not be verified") || !strings.Contains(html, "were not sent back") {
				t.Errorf("错误页文案不对: %s", html)
			}
			if !strings.Contains(env.logs.String(), `"event":"authorize.client_metadata_failed","reason":"`+tc.reason+`"`) {
				t.Errorf("没有留痕 (reason=%s)", tc.reason)
			}
		})
	}
	// 三种语言: ui_locales 优先
	env.docs.Handle(http.NotFound)
	for lang, want := range map[string]string{"ja": "クライアントを確認できません", "zh-CN": "无法确认发起这次授权的客户端", "en": "could not be verified"} {
		q := env.authorizeQuery(verifier, url.Values{"client_id": {metaDocPrefix + "lang-" + lang}, "ui_locales": {lang}})
		if html := bodyOf(t, env.get(t, "/authorize?"+q.Encode())); !strings.Contains(html, want) {
			t.Errorf("%s 的错误页缺 %q", lang, want)
		}
	}
}

// TestMetadataClient_限制 不能做普通登录; 回调必须在文档里; 超长的 client_id 在查登记时就被拒、不取文档。
func TestMetadataClient_限制(t *testing.T) {
	env := newMetaEnv(t, metaDocPrefix)
	const verifier = "meta-verifier-0123456789-0123456789-0123456789"

	// 不带资源的普通登录: 回投 invalid_request (客户端与回调都已核对, 可以回投)
	q := env.authorizeQuery(verifier, url.Values{"scope": {"openid"}})
	q.Del("resource")
	loc := mustLocation(t, env.get(t, "/authorize?"+q.Encode()), "普通登录")
	if loc.Query().Get("error") != "invalid_request" || !strings.HasPrefix(loc.String(), "http://localhost:53682/callback") {
		t.Errorf("普通登录应回投 invalid_request: %s", loc)
	}

	// 回调不在文档里: 在本站显示, 不回投
	bad := env.get(t, "/authorize?"+env.authorizeQuery(verifier, url.Values{"redirect_uri": {"https://evil.example.test/cb"}}).Encode())
	if bad.StatusCode != http.StatusBadRequest || bad.Header.Get("Location") != "" {
		t.Errorf("文档外的回调: %d %q", bad.StatusCode, bad.Header.Get("Location"))
	}
	// 只忽略端口: 路径不同也不行
	bad = env.get(t, "/authorize?"+env.authorizeQuery(verifier, url.Values{"redirect_uri": {"http://localhost:53682/other"}}).Encode())
	if bad.StatusCode != http.StatusBadRequest {
		t.Errorf("路径不同的本机回调: %d", bad.StatusCode)
	}

	// 超过列宽的 client_id: 与没登记一样, 不取文档、不碰数据库
	hits := env.docs.Hits()
	long := metaDocPrefix + strings.Repeat("a", client.MaxClientIDLength)
	q = env.authorizeQuery(verifier, url.Values{"client_id": {long}})
	if r := env.get(t, "/authorize?"+q.Encode()); r.StatusCode != http.StatusBadRequest || !strings.Contains(bodyOf(t, r), "client is not registered") {
		t.Errorf("超长的 client_id: %d", r.StatusCode)
	}
	if r := env.post(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {long}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("/token 超长的 client_id: %d", r.StatusCode)
	}
	if env.docs.Hits() != hits {
		t.Error("超长的 client_id 引发了取文档")
	}

	// 按网址认的客户端不带 secret; 带了就拒 (公开客户端)
	if r := env.post(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {env.clientID}, "client_secret": {"s"}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("带 secret 的按网址认客户端: %d", r.StatusCode)
	}
}

// metaClients 固定名单: 只有应用自己的登录客户端。
func metaClients(t *testing.T, sector string) *client.Registry {
	t.Helper()
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": {
		{ClientID: sector, ClientType: client.TypePublic, Name: "E2E App", RedirectURIs: []string{"https://app.example.test/cb"}, SkipConsent: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := client.NewRegistryFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}
