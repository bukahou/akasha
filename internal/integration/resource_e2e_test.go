package integration_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// 端到端, 资源服务器的视角: 进程内起 akasha (真实的协议核心、同意页、签名密钥与数据库),
// 一个公开客户端 (没有 secret, 只靠 PKCE, 回调到本机 —— 与本机命令行里的 MCP 客户端同形) 带 resource
// 走完 授权 → 同意 → 兑换 → 刷新 → 撤销; 拿到的访问令牌像应用那样只用 /jwks 的公钥离线验
// (签名、iss、aud、exp、typ)。只有上游登录那一步由测试直接调 CompleteAuthorize。

const e2eSalt = "e2e-test-salt-not-a-secret-00000000000000000"

type e2eEnv struct {
	srv       *httptest.Server
	http      *http.Client
	issuer    string
	clientID  string // 公开客户端 (没标 skip_consent)
	sector    string // 应用登录客户端的 client_id = 资源的 sector
	resource  string
	redirect  string
	user      *account.User
	consentDB func(userID account.UserID) (active, revoked int64)
}

func newE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	ctx := context.Background()
	db := storagetest.Open(t)
	tag := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	signer, verifier, keySet := newInteropKeys(t, db)

	accountRepo := storage.NewAccountStore(db)
	user, err := account.NewService(accountRepo).ResolveUpstreamIdentity(ctx, account.UpstreamIdentity{
		Provider: "e2e", Subject: tag, Email: tag + "@example.test", EmailVerified: true, Name: "E2E Test",
	})
	if err != nil {
		t.Fatalf("建测试用户失败: %v", err)
	}
	env := &e2eEnv{
		clientID: tag, sector: tag + "-login", resource: "https://" + tag + ".example.test/mcp",
		redirect: "http://127.0.0.1:53682/callback", user: user,
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM federated_identities WHERE provider = ? AND subject = ?", "e2e", tag)
		db.Exec("DELETE FROM users WHERE id = ?", user.ID)
		db.Exec("DELETE FROM consents WHERE user_id = ?", user.ID)
		for _, table := range []string{"auth_codes", "refresh_tokens", "pairwise_subs"} {
			db.Exec("DELETE FROM "+table+" WHERE client_id IN (?, ?)", env.clientID, env.sector)
		}
	})
	env.consentDB = func(userID account.UserID) (active, revoked int64) {
		db.Raw("SELECT COUNT(*) FROM consents WHERE user_id = ? AND revoked_at IS NULL", userID).Scan(&active)
		db.Raw("SELECT COUNT(*) FROM consents WHERE user_id = ? AND revoked_at IS NOT NULL", userID).Scan(&revoked)
		return
	}

	clients := e2eClients(t, env)
	resources := e2eResources(t, env, clients)
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(nil)
	env.issuer = "http://" + srv.Listener.Addr().String()
	repo := storage.NewGrantStore(db)
	svc := op.NewService(repo, repo, signer, accountRepo, env.issuer, e2eSalt, op.TTLConfig{
		IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 720 * time.Hour, AuthCode: time.Minute,
		RefreshMaxLifetime: 90 * 24 * time.Hour,
	})
	gate, err := consent.NewGate(storage.NewConsentStore(db), e2eSalt, false)
	if err != nil {
		t.Fatal(err)
	}
	opHandler := newOPHandler(t, op.HandlerDeps{
		Login:   loginLinks(),
		Service: svc, Clients: clients, Resources: resources, JWKS: keySet, Verifier: verifier,
		Consent: gate, Issuer: env.issuer, UILocales: bundle.Supported(),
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
	// 上游登录由测试代劳: 这两个地址代替联邦回调, 认证结果是固定的测试用户
	mux.HandleFunc("GET /test/upstream-done", func(w http.ResponseWriter, r *http.Request) {
		opHandler.CompleteAuthorize(w, r, r.URL.Query().Get("next"), user.ID)
	})
	mux.HandleFunc("GET /test/account-signin", func(w http.ResponseWriter, r *http.Request) {
		consentHandler.CompleteSignIn(w, r, consent.AccountPageNext, user.ID)
	})
	// 与生产相同的全局中间件 (限流不开: 这里测的是协议)
	srv.Config.Handler = server.Wrap(mux, server.Options{})
	srv.Start()
	t.Cleanup(srv.Close)
	env.srv = srv

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// 浏览器: 带 cookie, 不自动跟随跳转 (每一跳由测试看过再走)
	env.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return env
}

func e2eClients(t *testing.T, env *e2eEnv) *client.Registry {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("login-secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": {
		{ClientID: env.clientID, ClientType: client.TypePublic, Name: "E2E MCP Client", RedirectURIs: []string{"http://127.0.0.1:0/callback"}},
		{ClientID: env.sector, ClientType: client.TypeConfidential, SecretHash: string(hash), Name: "E2E App",
			RedirectURIs: []string{"https://app.example.test/cb"}, SkipConsent: true},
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

func e2eResources(t *testing.T, env *e2eEnv, clients *client.Registry) *resource.Registry {
	t.Helper()
	body := "resources:\n  - resource: " + env.resource + "\n    name: E2E API\n    sector: " + env.sector +
		"\n    access_token_ttl: 15m\n    scopes:\n      - name: e2e.read\n"
	path := filepath.Join(t.TempDir(), "resources.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := resource.NewRegistryFromFile(path, resource.LoadOptions{IsClient: clients.Has, Languages: []string{"zh-CN", "ja", "en"}})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func (e *e2eEnv) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := e.http.Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (e *e2eEnv) post(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	resp, err := e.http.PostForm(e.srv.URL+path, form)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func bodyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustLocation(t *testing.T, resp *http.Response, what string) *url.URL {
	t.Helper()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("%s: 返回 %d, 期望跳转: %s", what, resp.StatusCode, bodyOf(t, resp))
	}
	u, err := resp.Location()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return u
}

var (
	e2eCSRF   = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)
	e2eTicket = regexp.MustCompile(`name="ticket" value="([0-9a-f]+)"`)
)

// authorizeWithConsent 授权 → (上游登录) → 同意页点允许 → 回调里的授权码。
func (e *e2eEnv) authorizeWithConsent(t *testing.T, verifier string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {e.clientID}, "redirect_uri": {e.redirect},
		"state": {"e2e-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "resource": {e.resource}, "scope": {"e2e.read offline_access"},
	}
	login := mustLocation(t, e.get(t, "/authorize?"+q.Encode()), "/authorize")
	if login.Path != "/login" {
		t.Fatalf("/authorize 没去登录: %s", login)
	}
	toConsent := mustLocation(t, e.get(t, "/test/upstream-done?next="+url.QueryEscape(login.Query().Get("next"))), "上游登录之后")
	if toConsent.Path != "/consent" {
		t.Fatalf("没标 skip_consent、回调到本机的客户端没去同意页: %s", toConsent)
	}
	page := e.get(t, toConsent.RequestURI())
	if page.StatusCode != http.StatusOK {
		t.Fatalf("同意页返回 %d", page.StatusCode)
	}
	if csp := page.Header.Get("Content-Security-Policy"); strings.Contains(csp, "form-action") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("同意页的 CSP 限制了表单的去处 (回调的跳转会被浏览器拦下), 或丢了别的限制: %s", csp)
	}
	html := bodyOf(t, page)
	for _, want := range []string{"E2E MCP Client", "E2E API", "e2e.read", "127.0.0.1:53682"} {
		if !strings.Contains(html, want) {
			t.Errorf("同意页缺 %q", want)
		}
	}
	csrf, ticket := e2eCSRF.FindStringSubmatch(html), e2eTicket.FindStringSubmatch(html)
	if csrf == nil || ticket == nil {
		t.Fatalf("同意页没有表单字段: %s", html)
	}
	cb := mustLocation(t, e.post(t, "/consent", url.Values{"ticket": {ticket[1]}, "csrf": {csrf[1]}, "decision": {"allow"}}), "点允许")
	if cb.Scheme+"://"+cb.Host+cb.Path != e.redirect || cb.Query().Get("state") != "e2e-state" {
		t.Fatalf("回调不对: %s", cb)
	}
	// RFC 9207: 回调带 iss, 客户端据此确认是这个授权服务器
	if cb.Query().Get("iss") != e.issuer {
		t.Errorf("回调的 iss = %q, 期望 %q", cb.Query().Get("iss"), e.issuer)
	}
	return cb.Query().Get("code")
}

type e2eTokens struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

func (e *e2eEnv) token(t *testing.T, form url.Values) (*http.Response, e2eTokens) {
	t.Helper()
	form.Set("client_id", e.clientID) // 公开客户端: 只带 client_id, 不带 secret
	form.Set("resource", e.resource)
	resp := e.post(t, "/token", form)
	var ts e2eTokens
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&ts); err != nil {
			t.Fatal(err)
		}
	}
	return resp, ts
}

// verifyAsResourceServer 应用拿到访问令牌后做的事: 只用 /jwks 的公钥离线验, 不回 akasha 查。
func (e *e2eEnv) verifyAsResourceServer(t *testing.T, accessToken string) jwt.MapClaims {
	t.Helper()
	claims, tok, err := e.parseAsResourceServer(t, accessToken, e.resource)
	if err != nil {
		t.Fatalf("资源服务器验不过访问令牌: %v", err)
	}
	if typ, _ := tok.Header["typ"].(string); !strings.EqualFold(typ, "at+jwt") {
		t.Errorf("typ = %q, 期望 at+jwt (RFC 9068 §4)", typ)
	}
	if claims["client_id"] != e.clientID {
		t.Errorf("client_id = %v", claims["client_id"])
	}
	if want := op.PairwiseSub(e.sector, e.user.InternalID, e2eSalt); claims["sub"] != want {
		t.Errorf("sub 不是应用登录时会拿到的那个")
	}
	if exp, _ := claims["exp"].(float64); time.Until(time.Unix(int64(exp), 0)) > 15*time.Minute {
		t.Errorf("令牌时长超过了资源登记的 15 分钟")
	}
	return claims
}

// parseAsResourceServer 取 /jwks, 按 kid 找公钥, 验签名、算法、iss、aud (= audience)、exp、iat。
func (e *e2eEnv) parseAsResourceServer(t *testing.T, accessToken, audience string) (jwt.MapClaims, *jwt.Token, error) {
	t.Helper()
	resp, err := http.Get(e.issuer + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatalf("JWKS 不是合法的公钥集: %v", err)
	}
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(accessToken, claims, func(tok *jwt.Token) (any, error) {
		kid, _ := tok.Header["kid"].(string)
		keys := set.Key(kid)
		if len(keys) != 1 {
			return nil, fmt.Errorf("JWKS 里找不到 kid %q", kid)
		}
		return keys[0].Key, nil
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(e.issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	return claims, tok, err
}

// TestResourceE2E ⭐ 资源服务器视角的端到端。
func TestResourceE2E(t *testing.T) {
	env := newE2EEnv(t)

	// 发现文档: 客户端从 RFC 8414 的地址找到端点
	var meta map[string]any
	if err := json.Unmarshal([]byte(bodyOf(t, env.get(t, "/.well-known/oauth-authorization-server"))), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["issuer"] != env.issuer || meta["revocation_endpoint"] != env.issuer+"/revoke" ||
		meta["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("发现文档不对: %v", meta)
	}

	const verifier = "e2e-verifier-0123456789-0123456789-0123456789"
	code := env.authorizeWithConsent(t, verifier)
	resp, ts := env.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {env.redirect},
	})
	if resp.StatusCode != http.StatusOK || ts.AccessToken == "" || ts.RefreshToken == "" || ts.IDToken != "" {
		t.Fatalf("兑换: %d %+v", resp.StatusCode, ts)
	}
	if ts.Scope != "e2e.read" || ts.ExpiresIn != int64((15*time.Minute).Seconds()) {
		t.Errorf("兑换响应: scope=%q expires_in=%d", ts.Scope, ts.ExpiresIn)
	}
	claims := env.verifyAsResourceServer(t, ts.AccessToken)
	if claims["scope"] != "e2e.read" {
		t.Errorf("令牌的 scope = %v", claims["scope"])
	}
	// 必须被拒: 别的资源服务器 (aud 不是它) 用同一套校验, 不通过 (对照: 上面本资源通过)
	if _, _, err := env.parseAsResourceServer(t, ts.AccessToken, "https://other.example.test/mcp"); err == nil {
		t.Error("别的资源服务器也能接受这张令牌")
	}
	// /userinfo 不认给资源的令牌
	req, _ := http.NewRequest(http.MethodGet, env.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+ts.AccessToken)
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusUnauthorized {
		t.Errorf("/userinfo 接受了给资源的令牌: %v %v", r.StatusCode, err)
	} else {
		r.Body.Close()
	}

	// 刷新: 带同一个资源; 新令牌同样离线验得过
	resp, refreshed := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ts.RefreshToken}})
	if resp.StatusCode != http.StatusOK || refreshed.RefreshToken == "" || refreshed.RefreshToken == ts.RefreshToken {
		t.Fatalf("刷新: %d %+v", resp.StatusCode, refreshed)
	}
	env.verifyAsResourceServer(t, refreshed.AccessToken)

	// 客户端撤销 (RFC 7009): 之后不能再刷新
	if r := env.post(t, "/revoke", url.Values{"token": {refreshed.RefreshToken}, "client_id": {env.clientID}}); r.StatusCode != http.StatusOK {
		t.Fatalf("撤销接口返回 %d", r.StatusCode)
	}
	if r, _ := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.RefreshToken}}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("撤销后刷新返回 %d, 期望 400", r.StatusCode)
	}

	// 用户自己撤销: 重新授权 (回调到本机, 又问了一次) → 在「已授权的应用」页撤销 → refresh 作废
	code = env.authorizeWithConsent(t, verifier)
	_, again := env.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {env.redirect},
	})
	if again.RefreshToken == "" {
		t.Fatal("第二次授权没拿到 refresh")
	}
	if active, _ := env.consentDB(env.user.ID); active != 2 {
		t.Errorf("同意记录 %d 条有效, 期望 2 (每次同意新开一行)", active)
	}
	if loc := mustLocation(t, env.get(t, "/account/authorized-apps"), "没登录看已授权的应用"); loc.Path != "/login" {
		t.Errorf("没登录时跳到了 %s", loc)
	}
	mustLocation(t, env.get(t, "/test/account-signin"), "登录已授权的应用页")
	page := env.get(t, "/account/authorized-apps")
	html := bodyOf(t, page)
	if page.StatusCode != http.StatusOK || !strings.Contains(html, "E2E MCP Client") || !strings.Contains(html, "E2E API") {
		t.Fatalf("已授权的应用页: %d %s", page.StatusCode, html)
	}
	csrf := e2eCSRF.FindStringSubmatch(html)
	if csrf == nil {
		t.Fatal("页面没有防跨站令牌")
	}
	done := mustLocation(t, env.post(t, "/account/authorized-apps/revoke", url.Values{
		"csrf": {csrf[1]}, "client_id": {env.clientID}, "resource": {env.resource},
	}), "撤销")
	if done.Query().Get("revoked") != "1" {
		t.Errorf("撤销后跳到 %s", done)
	}
	if r, _ := env.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {again.RefreshToken}}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("用户撤销后刷新返回 %d, 期望 400", r.StatusCode)
	}
	if active, revoked := env.consentDB(env.user.ID); active != 0 || revoked != 2 {
		t.Errorf("撤销后同意记录: 有效 %d 条, 已撤销 %d 条; 期望 0 与 2 (不删行)", active, revoked)
	}
}
