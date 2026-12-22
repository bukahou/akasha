package idp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// minimalConfig 能装配的最小配置: 内存存储、空的客户端名单、没有上游。
func minimalConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		Issuer: "https://idp.example.test", SigningKey: testKey(t), Secret: strings.Repeat("s", MinSecretBytes),
		Accounts: account.NewMemoryStore(), Records: store.NewMemory(), Clients: &client.Registry{},
		DefaultLocale: "en", TTL: op.TTLConfig{IDToken: time.Minute, AccessToken: time.Minute, Refresh: time.Hour, AuthCode: time.Minute, RefreshMaxLifetime: time.Hour},
	}
}

// TestNewEngine_配置不完整 必填项缺了或上游重名: 返回 *SetupError, 指明是配置那一步, 什么都不装配。
func TestNewEngine_配置不完整(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Config)
		want   error
	}{
		"没有 issuer":         {func(c *Config) { c.Issuer = "" }, errNoIssuer},
		"没有签名私钥":            {func(c *Config) { c.SigningKey = nil }, errNoSigningKey},
		"密钥太短":              {func(c *Config) { c.Secret = strings.Repeat("s", MinSecretBytes-1) }, errShortSecret},
		"没有账号存储":            {func(c *Config) { c.Accounts = nil }, errNoAccounts},
		"没有协议状态存储":          {func(c *Config) { c.Records = nil }, errNoRecords},
		"没有客户端名单":           {func(c *Config) { c.Clients = nil }, errNoClients},
		"上游名不合法":            {func(c *Config) { c.Upstreams = []federation.OIDCUpstream{testUpstream("Bad/Name")} }, nil},
		"默认语言不支持":           {func(c *Config) { c.DefaultLocale = "xx" }, nil},
		"issuer 的协议是大写":     {func(c *Config) { c.Issuer = "HTTPS://idp.example.test" }, errIssuerScheme},
		"issuer 的协议大小写混用":   {func(c *Config) { c.Issuer = "Https://idp.example.test" }, errIssuerScheme},
		"issuer 不是 http(s)": {func(c *Config) { c.Issuer = "ftp://idp.example.test" }, errIssuerScheme},
		"授权码时长为零":           {func(c *Config) { c.TTL.AuthCode = 0 }, errBadTTL},
		"授权码超过 10 分钟":       {func(c *Config) { c.TTL.AuthCode = 11 * time.Minute }, errBadTTL},
		"access_token 超过一天": {func(c *Config) { c.TTL.AccessToken = 25 * time.Hour }, errBadTTL},
		"id_token 不到 1 秒":   {func(c *Config) { c.TTL.IDToken = time.Millisecond }, errBadTTL},
		"access_token 时长为负": {func(c *Config) { c.TTL.AccessToken = -time.Second }, errBadTTL},
		"refresh 链总寿命为零":    {func(c *Config) { c.TTL.RefreshMaxLifetime = 0 }, errBadTTL},
		"签名私钥模长不足": {func(c *Config) {
			small, err := rsa.GenerateKey(rand.Reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			c.SigningKey = small
		}, errWeakSigningKey},
		"重用宽限太长":   {func(c *Config) { c.RefreshReuseGrace = op.MaxRefreshReuseGrace + time.Second }, errRefreshReuseGrace},
		"重用宽限为负":   {func(c *Config) { c.RefreshReuseGrace = -time.Second }, errRefreshReuseGrace},
		"重用宽限不足一秒": {func(c *Config) { c.RefreshReuseGrace = 10 * time.Millisecond }, errRefreshReuseGrace},
		"上游重名": {func(c *Config) {
			c.Upstreams = []federation.OIDCUpstream{testUpstream("same"), testUpstream("same")}
		}, errDupUpstream},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := minimalConfig(t)
			tc.mutate(&cfg)
			e, err := NewEngine(cfg)
			var se *SetupError
			if e != nil || !errors.As(err, &se) {
				t.Fatalf("得到 (%v, %v), 期望 *SetupError", e, err)
			}
			if tc.want != nil && (se.Step != stepConfig || !errors.Is(err, tc.want)) {
				t.Errorf("步骤 %q、原因 %v, 期望配置那一步的 %v", se.Step, se.Err, tc.want)
			}
		})
	}
	if _, err := NewEngine(minimalConfig(t)); err != nil {
		t.Fatalf("对照: 最小配置装配失败: %v", err)
	}
}

// testUpstream 一个标准 OIDC 上游的说明 (构造不访问网络)。
func testUpstream(name string) federation.OIDCUpstream {
	return federation.OIDCUpstream{Name: name, IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s",
		FlowTTL: time.Minute}
}

// TestEngine_端点与就绪 装配好的内核: 发现文档与公钥集可用、/jwks 里有签名公钥; 就绪检查通过;
// Endpoints 就是协议端点的路由表; Run 在 ctx 取消后返回。
func TestEngine_端点与就绪(t *testing.T) {
	cfg := minimalConfig(t)
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.Register(mux)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/jwks", "/login", "/"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/jwks", nil))
	var jwks struct {
		Keys []struct{ Kid string } `json:"keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != e.signer.Kid() {
		t.Errorf("/jwks = %s (%v), 期望只有签名公钥 %s", w.Body.String(), err, e.signer.Kid())
	}
	for _, c := range e.Readiness() {
		if err := c.Probe(t.Context()); err != nil {
			t.Errorf("就绪检查 %s: %v", c.Name, err)
		}
	}
	// 上游: 非必需项, 没取到发现文档之前不就绪
	cfg.Upstreams = []federation.OIDCUpstream{testUpstream("up")}
	withUpstream, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if checks := withUpstream.Readiness(); len(checks) != 2 || checks[1].Name != "upstream-up" || !checks[1].Optional ||
		!errors.Is(checks[1].Probe(t.Context()), federation.ErrUpstreamUnavailable) {
		t.Errorf("上游的就绪检查: %+v", checks)
	}
	if !slices.Equal(e.Endpoints(), op.Endpoints()) {
		t.Errorf("Endpoints = %v, 期望协议端点的路由表 %v", e.Endpoints(), op.Endpoints())
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.Run(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消后 Run 没有返回")
	}
}

// TestSigningKeyCheck 当前签名公钥不在公布的公钥集里时不就绪。
func TestSigningKeyCheck(t *testing.T) {
	if c := signingKeyCheck("kid-current", kidSet{"kid-current": true, "kid-old": true}); c.Name != "signing-key" || c.Optional || c.Probe(t.Context()) != nil {
		t.Errorf("在公钥集里: %s %v %v", c.Name, c.Optional, c.Probe(t.Context()))
	}
	if err := signingKeyCheck("kid-current", kidSet{"kid-old": true}).Probe(t.Context()); !errors.Is(err, errSigningKeyNotPublished) {
		t.Errorf("不在公钥集里: %v", err)
	}
}

type kidSet map[string]bool

func (s kidSet) Publishes(kid string) bool { return s[kid] }

// TestSafeNext_与装配的判据相同 构造上游用的 SafeNext 与装配出的回跳判据 (登录页、联邦流程用的) 逐个输入相同。
func TestSafeNext_与装配的判据相同(t *testing.T) {
	e, err := NewEngine(minimalConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"", "/authorize?client_id=x", "/authorize", "/account/authorized-apps", "/account/authorized-apps?x",
		"https://evil.example.test/authorize", "//evil.example.test/authorize", "/login", "/consent", "/authorize?a=\\b"} {
		if got, want := SafeNext(next), e.safeNext(next); got != want {
			t.Errorf("%q: SafeNext = %v, 装配的判据 = %v", next, got, want)
		}
	}
	if !SafeNext("/account/authorized-apps") || SafeNext("https://evil.example.test/") {
		t.Error("对照: 「已授权的应用」页应当认, 外站地址不该认")
	}
}

// TestClientDirectories_按网址认客户端 功能关着时两种视图都只是固定名单; 开着时两种视图都先查名单,
// 后信道只按前缀认、不取文档。
func TestClientDirectories_按网址认客户端(t *testing.T) {
	cfg := minimalConfig(t)
	reg := cfg.Clients
	front, back, err := newClientDirectories(cfg, nil)
	if err != nil || front != reg || back != reg {
		t.Errorf("功能关着时应当只有固定名单: %T %T %v", front, back, err)
	}

	cfg.TrustedClientURLPrefixes, err = clientmeta.ParseTrustedPrefixes([]string{"https://client.example.test/oauth/", "https://other.example.test/x/"})
	if err != nil {
		t.Fatal(err)
	}
	front, back, err = newClientDirectories(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 后信道只按前缀认, 不取文档: 前缀下的网址立刻认出, 是公开客户端
	c, err := back.FindByClientID(t.Context(), "https://client.example.test/oauth/doc")
	if err != nil || !c.FromMetadataDocument || !c.IsPublic() {
		t.Errorf("后信道: %+v %v", c, err)
	}
	if _, err := front.FindByClientID(t.Context(), "example-app"); !errors.Is(err, client.ErrClientNotFound) {
		t.Errorf("前信道对不是网址的 client_id: %v", err)
	}
	if _, ok := front.(client.Chain); !ok {
		t.Errorf("前信道不是名单 + 按网址认: %T", front)
	}
}

// 签名用的这把不在公布的公钥集里: 不启动 (签出的令牌下游都验不过)。
func TestNewEngine_签名公钥没公布就不启动(t *testing.T) {
	private, err := keys.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := minimalConfig(t)
	if cfg.PublicKeys, err = keys.OpenSigningKeyOnly(private, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(cfg); !errors.Is(err, keys.ErrSigningKeyNotPublished) {
		t.Errorf("公布的是另一把: %v", err)
	}
	cfg.SigningKey = private
	if _, err := NewEngine(cfg); err != nil {
		t.Errorf("对照: 公布的就是这把: %v", err)
	}
}
