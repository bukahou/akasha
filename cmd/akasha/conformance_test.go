package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/internal/telemetry"
	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// TestConformance ⭐ HTTP 黑盒测试 (conformance.Run) 对着进程内起的完整 akasha 跑: 与生产相同的
// 配置读取 (环境变量 → loadSettings) 与装配 (assemble), 真实的数据库 (本次独占的临时库, 迁移到
// 最新), 只有上游 (Google) 换成测试里的假 OIDC 服务、取客户端说明文档时连到本地的假文档服务。
func TestConformance(t *testing.T) {
	host := startAkasha(t)
	conformance.Run(t, host.target)
	t.Run("装配_签出的sub按配置的盐与上游身份计算", host.checkPairwiseWiring)
}

// checkPairwiseWiring 套件跑完后, 本次库里登记的每一条 pairwise 映射都要等于按配置的盐与上游身份
// 在这里独立重算的值: internal_id = SHA256(provider \x00 subject), sub = HMAC-SHA256(盐, client_id \x00 internal_id)。
// 公式本身由 account 与 op 的固定向量测试守着; 这里守的是装配: 盐与上游身份经配置、外壳、idp.NewEngine
// 传到签发处的途中没有被换掉或另行派生 (那会让每个人在每个应用里的 sub 都变掉, 而黑盒测试只比较
// 同一次运行里的 sub, 看不出来)。签进令牌的 sub 与登记的是同一个值: /userinfo 按登记的映射反查, 套件里验过。
func (h *akashaHost) checkPairwiseWiring(t *testing.T) {
	var rows []struct {
		ClientID   string
		Sub        string
		InternalID string
		Provider   string
		Subject    string
	}
	err := h.db.Raw("SELECT p.client_id, p.sub, u.internal_id, fi.provider, fi.subject FROM pairwise_subs p " +
		"JOIN users u ON u.id = p.user_id JOIN federated_identities fi ON fi.user_id = u.id").Scan(&rows).Error
	if err != nil {
		t.Fatalf("读 pairwise 映射: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("套件跑完后库里没有任何 pairwise 映射")
	}
	for _, r := range rows {
		sum := sha256.Sum256([]byte(r.Provider + "\x00" + r.Subject))
		if want := hex.EncodeToString(sum[:]); r.InternalID != want {
			t.Errorf("上游身份 (%s, %s) 的 internal_id = %s, 按公式应为 %s", r.Provider, r.Subject, r.InternalID, want)
			continue
		}
		mac := hmac.New(sha256.New, []byte(h.salt))
		mac.Write([]byte(r.ClientID + "\x00" + r.InternalID))
		if want := hex.EncodeToString(mac.Sum(nil)); r.Sub != want {
			t.Errorf("客户端 %s 拿到的 sub = %s, 按配置的盐应为 %s", r.ClientID, r.Sub, want)
		}
	}
}

// akashaHost 进程内起的 akasha 与它的测试替身。
type akashaHost struct {
	target   conformance.Target
	upstream *fakeUpstream
	db       *gorm.DB
	// salt 本次配置的 AKASHA_PAIRWISE_SALT
	salt string
	// logs 进程的日志 (默认 logger, 与生产相同的 handler)
	logs *lockedBuffer
}

// 测试客户端与资源的固定值 (登记进本次的 clients.yaml 与 resources.yaml)。
const (
	confMetadataPrefix = "https://client.example.test/oauth/"
	confResourceScope  = "conformance.read"
	confResourceTTL    = 15 * time.Minute
)

func startAkasha(t *testing.T) *akashaHost {
	t.Helper()
	logs := captureDefaultLog(t)

	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + srv.Listener.Addr().String()
	upstream := newFakeUpstream(t)
	docs := clientmetatest.NewServer(t)
	// 说明文档服务: 按请求的路径回一份 client_id 与之相同的合格文档 (公开客户端, 本机回调)
	docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  "https://client.example.test" + r.URL.Path,
			"client_name":                "Conformance Metadata Client",
			"redirect_uris":              []string{"http://localhost/callback"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_method": "none",
		})
	})

	target := conformance.Target{
		Issuer: issuer,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
		// 机密客户端的密钥含表单编码里有特殊含义的字符: Basic 认证前要编码, 服务端要解码
		Login: conformance.ClientFixture{ID: "conformance-login", Secret: "login+secret/" + randomHex(t, 16) + ":=",
			RedirectURI: "https://login.example.test/cb", PostLogoutRedirectURI: "https://login.example.test/logged-out"},
		OtherLogin: conformance.ClientFixture{ID: "conformance-other-login", Secret: randomHex(t, 32),
			RedirectURI: "https://other.example.test/cb"},
		ThirdParty: conformance.ClientFixture{ID: "conformance-third-party", Secret: randomHex(t, 32),
			RedirectURI: "https://third.example.test/cb"},
		// 回调登记成不带端口的 http://127.0.0.1/callback, 实际回调带端口 (RFC 8252 §7.3)
		Public:   conformance.ClientFixture{ID: "conformance-public", RedirectURI: "http://127.0.0.1:53682/callback"},
		Resource: conformance.ResourceFixture{URI: "https://api.login.example.test/mcp", Scope: confResourceScope, AccessTokenTTL: confResourceTTL},
		MetadataClient: &conformance.MetadataClientFixture{
			ClientID:          confMetadataPrefix + "conformance",
			UntrustedClientID: "https://client.example.test/untrusted/conformance",
			RedirectURI:       "http://localhost:53682/callback",
		},
	}
	dir := t.TempDir()
	clientsFile := writeConformanceClients(t, dir, target)
	resourcesFile := filepath.Join(dir, "resources.yaml")
	writeFile(t, resourcesFile, "resources:\n  - resource: "+target.Resource.URI+"\n    name: Conformance API\n    sector: "+
		target.Login.ID+"\n    access_token_ttl: "+confResourceTTL.String()+"\n    scopes:\n      - name: "+confResourceScope+"\n")
	keyFile := filepath.Join(dir, "signing-key.pem")
	writeSigningKey(t, keyFile)
	salt := randomHex(t, 32)

	// 配置: 先清掉开发机终端里可能加载的 AKASHA_* 与 OTEL_* (测试库的连接串除外), 再给本次的值
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if (strings.HasPrefix(key, "AKASHA_") || strings.HasPrefix(key, "OTEL_")) && key != storagetest.DSNEnv {
			t.Setenv(key, "")
			os.Unsetenv(key)
		}
	}
	for key, value := range map[string]string{
		"AKASHA_ISSUER": issuer,
		// 装配用下面 storagetest 开的库, 这一项只为通过配置校验
		"AKASHA_DB_DSN":                           "user:password@tcp(127.0.0.1:3306)/akasha",
		"AKASHA_CLIENTS_FILE":                     clientsFile,
		"AKASHA_RESOURCES_FILE":                   resourcesFile,
		"AKASHA_SIGNING_KEY_PATH":                 keyFile,
		"AKASHA_PAIRWISE_SALT":                    salt,
		"AKASHA_GOOGLE_CLIENT_ID":                 upstream.clientID,
		"AKASHA_GOOGLE_CLIENT_SECRET":             upstream.clientSecret,
		"AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES": confMetadataPrefix,
		// 套件从同一个来源地址发几百个请求; 这里测的是协议, 不是限流
		"AKASHA_RATE_LIMIT_ENABLED": "false",
	} {
		t.Setenv(key, value)
	}
	settings, err := loadSettings()
	if err != nil {
		t.Fatalf("配置不合法: %v", err)
	}
	db := storagetest.OpenMigratedScratchDatabase(t)
	tracing, err := telemetry.Start(t.Context(), settings.tracing)
	if err != nil {
		t.Fatal(err)
	}
	sourceLimits, clientLimiter, err := settings.rateLimits.build()
	if err != nil {
		t.Fatal(err)
	}
	app, err := assemble(settings, db, wiring{
		sourceLimits:  sourceLimits,
		clientLimiter: clientLimiter,
		trace:         tracing.Middleware,
		// 与生产相同的 Google 上游参数 (名字 google、范围、prompt), 只有 issuer 换成假上游
		newUpstream: func(g federation.GoogleSettings) (*federation.OIDCProvider, error) {
			o := g.OIDC()
			o.IssuerURL = upstream.srv.URL
			return federation.NewOIDCProvider(o)
		},
		clientMetadata: idp.ClientMetadataTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
	})
	if err != nil {
		t.Fatalf("装配失败: %v\n%s", err, logs)
	}
	srv.Config.Handler = app.handler
	srv.Start()
	t.Cleanup(srv.Close)

	// 后台任务照生产那样跑 (临时库独占, 清理过期记录不碰别人的数据); 测试结束前停下并等它们退出
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, run := range app.background {
		wg.Go(func() { run(ctx) })
	}
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	host := &akashaHost{target: target, upstream: upstream, db: db, salt: salt, logs: logs}
	host.target.SignIn = host.signIn
	host.target.Consent = consentOnPage
	host.target.RevokeConsent = host.revokeConsent
	host.target.InternalIDs = host.internalIDs
	host.target.DisableUser = host.disableUser
	return host
}

// disableUser 封禁测试用户: 把他的账号状态改成 banned (users.status 的取值见 scripts/schema.sql;
// 本次独占的临时库里, 只改这一行)。
func (h *akashaHost) disableUser(t *testing.T, user conformance.TestUser) {
	t.Helper()
	res := h.db.Exec("UPDATE users u JOIN federated_identities fi ON fi.user_id = u.id SET u.status = 'banned' "+
		"WHERE fi.provider = ? AND fi.subject = ?", "google", user.Key)
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("封禁测试用户 %s: 改了 %d 行 (%v), 期望 1 行", user.Key, res.RowsAffected, res.Error)
	}
}

// revokeConsent 「已授权的应用」页: 经上游登录 → 在 (clientID, resource) 那一行点撤销。
func (h *akashaHost) revokeConsent(t *testing.T, b *conformance.Browser, user conformance.TestUser, clientID, resource string) {
	t.Helper()
	resp := h.signIn(t, b, b.Get(t, h.target.Issuer+"/account/authorized-apps"), user)
	for hops := 0; resp.StatusCode != http.StatusOK; hops++ {
		if hops == 5 {
			t.Fatalf("登录之后没回到「已授权的应用」页: %d %s", resp.StatusCode, resp.Request.URL)
		}
		resp = b.Follow(t, resp)
	}
	if resp.Request.URL.Path != "/account/authorized-apps" {
		t.Fatalf("登录之后到了 %s, 期望「已授权的应用」页", resp.Request.URL)
	}
	// 每一行一个表单: 隐藏字段 csrf、client_id、resource
	type revokeForm struct {
		action string
		fields url.Values
	}
	var forms []revokeForm
	for _, el := range htmlStartTags(t, conformance.Body(t, resp)) {
		switch {
		case el.Name.Local == "form" && strings.EqualFold(attrOf(el, "method"), http.MethodPost):
			forms = append(forms, revokeForm{action: attrOf(el, "action"), fields: url.Values{}})
		case el.Name.Local == "input" && attrOf(el, "type") == "hidden" && len(forms) > 0:
			forms[len(forms)-1].fields.Set(attrOf(el, "name"), attrOf(el, "value"))
		}
	}
	for _, f := range forms {
		if f.fields.Get("client_id") == clientID && f.fields.Get("resource") == resource {
			done := conformance.MustLocation(t, b.PostForm(t, resolveRef(t, resp.Request.URL, f.action), f.fields))
			if done.Query().Get("revoked") != "1" {
				t.Fatalf("撤销之后跳到了 %s", done)
			}
			return
		}
	}
	t.Fatalf("「已授权的应用」页上没有 (%s, %q) 这一行: %s", clientID, resource, conformance.Body(t, resp))
}

// signIn 登录页 → 点「用 Google 登录」→ 假上游 (这一趟登录 user) → akasha 的联邦回调。
func (h *akashaHost) signIn(t *testing.T, b *conformance.Browser, login *http.Response, user conformance.TestUser) *http.Response {
	t.Helper()
	page := b.Follow(t, login)
	if page.StatusCode != http.StatusOK || page.Request.URL.Path != "/login" {
		t.Fatalf("授权请求停车之后到了 %s (%d), 期望登录页", page.Request.URL, page.StatusCode)
	}
	var start string
	for _, el := range htmlStartTags(t, conformance.Body(t, page)) {
		if el.Name.Local == "a" && slices.Contains(strings.Fields(attrOf(el, "class")), "federated") {
			start = attrOf(el, "href")
		}
	}
	if start == "" {
		t.Fatalf("登录页上没有上游登录的入口: %s", conformance.Body(t, page))
	}
	toUpstream := conformance.MustLocation(t, b.Get(t, resolveRef(t, page.Request.URL, start)))
	if !strings.HasPrefix(toUpstream.String(), h.upstream.srv.URL+"/") {
		t.Fatalf("登录入口跳到了 %s, 期望上游的授权页", toUpstream)
	}
	h.upstream.approve(toUpstream.Query().Get("state"), user)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	return b.Get(t, back.String())
}

// consentOnPage 在同意页的表单上点允许或拒绝 (带上表单里的隐藏字段)。
func consentOnPage(t *testing.T, b *conformance.Browser, page *http.Response, allow bool) *http.Response {
	t.Helper()
	var action string
	fields := url.Values{}
	var decisions []string
	for _, el := range htmlStartTags(t, conformance.Body(t, page)) {
		switch el.Name.Local {
		case "form":
			if strings.EqualFold(attrOf(el, "method"), http.MethodPost) {
				action = attrOf(el, "action")
			}
		case "input":
			if attrOf(el, "type") == "hidden" {
				fields.Set(attrOf(el, "name"), attrOf(el, "value"))
			}
		case "button":
			if attrOf(el, "name") == "decision" {
				decisions = append(decisions, attrOf(el, "value"))
			}
		}
	}
	if action == "" || !slices.Contains(decisions, "allow") || !slices.Contains(decisions, "deny") {
		t.Fatalf("%s 不是同意页: %s", page.Request.URL, conformance.Body(t, page))
	}
	decision := "deny"
	if allow {
		decision = "allow"
	}
	fields.Set("decision", decision)
	return b.PostForm(t, resolveRef(t, page.Request.URL, action), fields)
}

// internalIDs 这个人在 akasha 里的表内主键与 internal_id (从上游身份查)。
func (h *akashaHost) internalIDs(t *testing.T, user conformance.TestUser) []string {
	t.Helper()
	var row struct {
		ID         int64
		InternalID string
	}
	err := h.db.Raw("SELECT u.id, u.internal_id FROM users u JOIN federated_identities fi ON fi.user_id = u.id "+
		"WHERE fi.provider = ? AND fi.subject = ?", "google", user.Key).Scan(&row).Error
	if err != nil || row.ID == 0 || row.InternalID == "" {
		t.Fatalf("查不到测试用户 %s 的账号: %v", user.Key, err)
	}
	return []string{strconv.FormatInt(row.ID, 10), row.InternalID}
}

// writeConformanceClients 把 Target 的客户端写成 clients.yaml (与生产相同的文件加载与校验)。
func writeConformanceClients(t *testing.T, dir string, target conformance.Target) string {
	t.Helper()
	hash := func(secret string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	confidential := func(c conformance.ClientFixture, name string, skipConsent bool) client.Client {
		out := client.Client{ClientID: c.ID, ClientType: client.TypeConfidential, SecretHash: hash(c.Secret), Name: name,
			RedirectURIs: []string{c.RedirectURI}, SkipConsent: skipConsent}
		if c.PostLogoutRedirectURI != "" {
			out.PostLogoutRedirectURIs = []string{c.PostLogoutRedirectURI}
		}
		return out
	}
	entries := []client.Client{
		confidential(target.Login, "Conformance Login", true),
		confidential(target.OtherLogin, "Conformance Other Login", true),
		confidential(target.ThirdParty, "Conformance Third Party", false),
		{ClientID: target.Public.ID, ClientType: client.TypePublic, Name: "Conformance Public",
			RedirectURIs: []string{"http://127.0.0.1/callback"}},
	}
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "clients.yaml")
	writeFile(t, path, string(raw))
	return path
}

// writeSigningKey 运行时生成签名私钥写进临时文件 (PKCS#8 PEM, 与生产的文件形态相同)。
func writeSigningKey(t *testing.T, path string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}
