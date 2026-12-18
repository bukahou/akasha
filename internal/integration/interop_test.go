package integration_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// 互操作: 用通用的第三方 RP 库 (coreos/go-oidc + x/oauth2) 当一个守规范的下游,
// 对着进程内起的 akasha 走一遍: 发现文档 → 授权 → 换令牌 → 验 id_token →
// /userinfo → 刷新。真实的 Handler、Service、签名密钥与数据库存储, 只有上游认证
// 那一步由测试直接调 CompleteAuthorize (上游是 Google, 不在测试范围内)。
//
// 这些库校验的是规范, 不是本仓的约定: discovery 的 issuer 与地址一致、JWKS 里
// 按 kid 找到公钥、RS256、iss / aud / exp / nonce / at_hash、userinfo 的 sub 与
// id_token 一致、Basic 认证里的凭证按表单编码。

// interopSecret 含表单编码里有特殊含义的字符: x/oauth2 放进 Basic 前会编码, 服务端要解码。
const interopSecret = "interop+secret/with:special=chars"

type interopEnv struct {
	server   *httptest.Server
	handler  *op.Handler
	clientID string
	redirect string
	userID   account.UserID
}

func newInteropEnv(t *testing.T) *interopEnv {
	t.Helper()
	ctx := context.Background()
	db := storagetest.Open(t)
	tag := fmt.Sprintf("interop-%d", time.Now().UnixNano())

	// 签名密钥: 运行时生成, 写进临时文件交给 keys.Open (它会把公钥登记进库)
	signer, verifier, keySet := newInteropKeys(t, db)

	// 用户: 走与联邦回调相同的建号路径
	accountRepo := storage.NewAccountStore(db)
	user, err := account.NewService(accountRepo).ResolveUpstreamIdentity(ctx, account.UpstreamIdentity{
		Provider: "interop", Subject: tag,
		Email: tag + "@example.test", EmailVerified: true, Name: "Interop Test",
	})
	if err != nil {
		t.Fatalf("建测试用户失败: %v", err)
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM federated_identities WHERE provider = ? AND subject = ?", "interop", tag)
		db.Exec("DELETE FROM users WHERE id = ?", user.ID)
		for _, table := range []string{"auth_codes", "refresh_tokens", "pairwise_subs"} {
			db.Exec("DELETE FROM "+table+" WHERE client_id = ?", tag)
		}
	})

	env := &interopEnv{clientID: tag, redirect: "https://interop.example.test/cb", userID: user.ID}
	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + srv.Listener.Addr().String()

	repo := storage.NewGrantStore(db)
	svc := op.NewService(repo, repo, signer, accountRepo, issuer, "interop-test-salt-not-a-secret-000000000000", op.TTLConfig{
		IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 720 * time.Hour, AuthCode: time.Minute,
		RefreshMaxLifetime: 90 * 24 * time.Hour,
	})
	env.handler = newOPHandler(t, op.HandlerDeps{
		Login:   loginLinks(),
		Service: svc, Clients: interopRegistry(t, env.clientID, env.redirect), JWKS: keySet, Verifier: verifier, Issuer: issuer,
	})
	mux := http.NewServeMux()
	env.handler.Register(mux)
	srv.Config.Handler = mux
	srv.Start()
	t.Cleanup(srv.Close)
	env.server = srv
	return env
}

func newInteropKeys(t *testing.T, db *gorm.DB) (*keys.Signer, *keys.Verifier, *keys.ActiveKeySet) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成签名密钥失败: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("编码签名密钥失败: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("写签名密钥失败: %v", err)
	}
	signer, verifier, keySet, err := keys.Open(t.Context(), keys.Settings{PrivateKeyPath: path, Registry: storage.NewSigningKeyStore(db)})
	if err != nil {
		t.Fatalf("加载签名密钥失败: %v", err)
	}
	t.Cleanup(func() { db.Exec("DELETE FROM signing_keys WHERE kid = ?", signer.Kid()) })
	return signer, verifier, keySet
}

func interopRegistry(t *testing.T, clientID, redirect string) *client.Registry {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(interopSecret), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("生成 secret 哈希失败: %v", err)
	}
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": {{
		ClientID: clientID, ClientType: client.TypeConfidential, SecretHash: string(hash),
		Name: "interop", RedirectURIs: []string{redirect},
		SkipConsent: true, // 部署者自己的应用: 登录不经同意页
	}}})
	if err != nil {
		t.Fatalf("生成 clients 文件失败: %v", err)
	}
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("写 clients 文件失败: %v", err)
	}
	reg, err := client.NewRegistryFromFile(path)
	if err != nil {
		t.Fatalf("加载 clients 文件失败: %v", err)
	}
	return reg
}

// authorize 让浏览器那一段走完: GET 授权地址 → 302 去登录页 → (上游认证) → 回调里的授权码。
func (e *interopEnv) authorize(t *testing.T, authURL string) string {
	t.Helper()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatalf("请求授权地址失败: %v", err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Path != "/login" {
		t.Fatalf("授权地址返回 %d → %q, 期望 302 去登录页", resp.StatusCode, resp.Header.Get("Location"))
	}

	w := httptest.NewRecorder()
	e.handler.CompleteAuthorize(w, httptest.NewRequest(http.MethodGet, "/federation/interop/callback", nil),
		loc.Query().Get("next"), e.userID)
	cb, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || err != nil || cb.Query().Get("code") == "" {
		t.Fatalf("认证完成后返回 %d → %q, 期望 302 带授权码回调", w.Code, w.Header().Get("Location"))
	}
	return cb.Query().Get("code")
}

func TestInterop_第三方RP库走完整流程(t *testing.T) {
	e := newInteropEnv(t)
	ctx := context.Background()

	provider, err := oidc.NewProvider(ctx, e.server.URL)
	if err != nil {
		t.Fatalf("go-oidc 读发现文档失败: %v", err)
	}
	endpoint := provider.Endpoint()
	// 只用 Basic: 自动探测会在 Basic 失败后改用表单重试, 那样测不出服务端是否解码了 Basic
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	cfg := oauth2.Config{
		ClientID: e.clientID, ClientSecret: interopSecret, Endpoint: endpoint, RedirectURL: e.redirect,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile", oidc.ScopeOfflineAccess},
	}

	verifier := oauth2.GenerateVerifier()
	const state, nonce = "interop-state", "interop-nonce"
	code := e.authorize(t, cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)))

	token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("x/oauth2 换令牌失败: %v", err)
	}
	if token.RefreshToken == "" {
		t.Error("申请了 offline_access 却没有 refresh_token")
	}

	idVerifier := provider.Verifier(&oidc.Config{ClientID: e.clientID})
	rawID, _ := token.Extra("id_token").(string)
	idToken, err := idVerifier.Verify(ctx, rawID)
	if err != nil {
		t.Fatalf("go-oidc 验 id_token 失败: %v", err)
	}
	if idToken.Nonce != nonce {
		t.Errorf("id_token 的 nonce = %q, 期望 %q", idToken.Nonce, nonce)
	}
	if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
		t.Errorf("at_hash 与 access_token 对不上: %v", err)
	}
	var idClaims struct {
		Email    string `json:"email"`
		AuthTime int64  `json:"auth_time"`
	}
	if err := idToken.Claims(&idClaims); err != nil {
		t.Fatalf("读 id_token 的 claims 失败: %v", err)
	}
	if idClaims.Email != e.clientID+"@example.test" || idClaims.AuthTime == 0 {
		t.Errorf("id_token 的 email = %q, auth_time = %d; 期望测试用户的邮箱与认证时刻", idClaims.Email, idClaims.AuthTime)
	}
	// 认证发生在签发之前 (OIDC Core §2)
	if idClaims.AuthTime > idToken.IssuedAt.Unix() {
		t.Errorf("auth_time = %d 晚于 iat = %d", idClaims.AuthTime, idToken.IssuedAt.Unix())
	}

	userInfo, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		t.Fatalf("go-oidc 调 /userinfo 失败: %v", err)
	}
	if userInfo.Subject != idToken.Subject || userInfo.Email != idClaims.Email {
		t.Errorf("/userinfo 的 (sub, email) = (%q, %q), 期望与 id_token 一致 (%q, %q)",
			userInfo.Subject, userInfo.Email, idToken.Subject, idClaims.Email)
	}

	// 刷新: 让 x/oauth2 认为 access_token 已过期, 它会用 refresh_token 换一套新的
	token.Expiry = time.Now().Add(-time.Minute)
	refreshed, err := cfg.TokenSource(ctx, token).Token()
	if err != nil {
		t.Fatalf("x/oauth2 刷新失败: %v", err)
	}
	if refreshed.AccessToken == token.AccessToken || refreshed.RefreshToken == token.RefreshToken {
		t.Error("刷新后的 access_token 或 refresh_token 没有换新")
	}
	rawRefreshedID, _ := refreshed.Extra("id_token").(string)
	refreshedID, err := idVerifier.Verify(ctx, rawRefreshedID)
	if err != nil {
		t.Fatalf("go-oidc 验刷新后的 id_token 失败: %v", err)
	}
	var refreshedClaims struct {
		AuthTime int64 `json:"auth_time"`
	}
	if err := refreshedID.Claims(&refreshedClaims); err != nil {
		t.Fatalf("读刷新后的 claims 失败: %v", err)
	}
	if refreshedID.Subject != idToken.Subject || refreshedClaims.AuthTime != idClaims.AuthTime {
		t.Errorf("刷新后的 (sub, auth_time) = (%q, %d), 期望沿用 (%q, %d)",
			refreshedID.Subject, refreshedClaims.AuthTime, idToken.Subject, idClaims.AuthTime)
	}
}
