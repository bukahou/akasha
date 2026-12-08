package op

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/client"
	"github.com/bukahou/akasha/internal/resource"
)

// 完整流程测试: 真实的 Handler 与 Service, 只把存储、读用户、签名换成内存实现。
//
//	GET /authorize → 302 /login?next=… → (上游认证, 由测试直接调 CompleteAuthorize)
//	→ 302 回调?code=… → POST /token 兑换 → POST /token 刷新
//
// 每个"必须被拒"的用例都配一个"必须通过"的对照: 对照通过, 才说明被拒的原因
// 确实是用例改动的那一项, 而不是装置本身坏了。
//
// 内存存储与 Repository 跑同一组契约测试 (grantstore_contract_test.go)。

// flowSalt 测试用的 pairwise 盐, 一眼即假。
const flowSalt = "flow-test-salt-not-a-secret-0000000000000000"

// flowScope 申请 offline_access: 按 OIDC Core §11, refresh 令牌属于这项授权。
const flowScope = "openid email profile offline_access"

// flowRefreshMaxLifetime refresh 链的总寿命 (与默认配置相同)。
const flowRefreshMaxLifetime = 90 * 24 * time.Hour

// 两个 PKCE verifier, 都满足 RFC 7636 的长度与字符集。
const (
	verifierA = "flow-verifier-a-0123456789-0123456789-0123456789"
	verifierB = "flow-verifier-b-0123456789-0123456789-0123456789"
)

type flowClient struct {
	id, secret string
	redirects  []string // 第一条是默认回调
}

func (c flowClient) redirect() string { return c.redirects[0] }

var (
	appA = flowClient{
		id: "example-app", secret: "example-app-secret",
		redirects: []string{"https://app.example.test/cb", "https://app.example.test/cb2"},
	}
	appB = flowClient{
		id: "other-app", secret: "other-app-secret",
		redirects: []string{"https://other.example.test/cb"},
	}
	// appC 的 secret 含表单编码里有特殊含义的字符, 测 Basic 认证的解码
	appC = flowClient{
		id: "third-app", secret: "third+app/secret:with=chars",
		redirects: []string{"https://third.example.test/cb"},
	}
)

// flowKey 测试运行时生成的签名密钥, 不落盘。生成一次复用: RSA-2048 生成要上百毫秒。
var flowKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// testSigner ClaimsSigner 的测试实现: 与 keys.Signer 一样签 RS256 并带 kid 与 typ。
type testSigner struct{}

func (testSigner) SignClaims(typ string, claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "flow-test-kid"
	tok.Header["typ"] = typ
	return tok.SignedString(flowKey())
}

// testVerifier TokenVerifier 的测试实现: 固定校验与 keys.Verifier 相同
// (只认 RS256、exp 必填), 调用方给的 opts 原样交给 golang-jwt。
type testVerifier struct{}

func (testVerifier) VerifyToken(_ context.Context, token string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	base := []jwt.ParserOption{jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired()}
	return jwt.ParseWithClaims(token, jwt.MapClaims{}, flowPublicKey, append(base, opts...)...)
}

func (testVerifier) VerifyTokenIgnoringExpiry(_ context.Context, token string) (*jwt.Token, error) {
	return jwt.ParseWithClaims(token, jwt.MapClaims{}, flowPublicKey,
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithoutClaimsValidation())
}

func flowPublicKey(*jwt.Token) (any, error) { return &flowKey().PublicKey, nil }

type flowFixture struct {
	mux     *http.ServeMux
	handler *Handler
	users   *memUsers
	user    account.User // 一个正常状态、资料齐全的用户
}

func newFlowFixture(t *testing.T) *flowFixture {
	t.Helper()
	return newFlowFixtureWith(t, newMemGrantStore())
}

// newFlowFixtureWith 同 newFlowFixture, 授权记录存储由调用方给 (例如会出故障的存储);
// opts 可以再改 Handler 的依赖 (例如装上限流)。
func newFlowFixtureWith(t *testing.T, store grantStoreUnderTest, opts ...func(*HandlerDeps)) *flowFixture {
	t.Helper()
	users := newMemUsers()
	user := users.add(account.User{
		InternalID:    account.DeriveInternalID("example-provider", "000000000000000000001"),
		Username:      "someone",
		Email:         "someone@example.test",
		EmailVerified: true,
		Name:          "Some One",
		AvatarURL:     "https://example.test/a.png",
		Status:        account.StatusActive,
	})
	svc := NewService(store, store, testSigner{}, users, testIssuer, flowSalt, TTLConfig{
		IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 720 * time.Hour, AuthCode: time.Minute,
		RefreshMaxLifetime: flowRefreshMaxLifetime,
	})
	// 公钥集传 nil: 它只服务 /jwks。签名走 Service 的 ClaimsSigner,
	// /userinfo 与登出的验签走 TokenVerifier, 两者都是测试实现。
	deps := HandlerDeps{Service: svc, Clients: flowRegistry(t), Verifier: testVerifier{}, Issuer: testIssuer, Login: testLoginLinks()}
	for _, opt := range opts {
		opt(&deps)
	}
	h := newTestHandler(t, deps)
	mux := http.NewServeMux()
	h.Register(mux)
	return &flowFixture{mux: mux, handler: h, users: users, user: user}
}

// flowRegistry 由三个 confidential client 组成的注册表, 走与生产相同的文件加载与校验。
func flowRegistry(t *testing.T) *client.Registry {
	t.Helper()
	var entries []client.Client
	for _, c := range []flowClient{appA, appB, appC} {
		hash, err := bcrypt.GenerateFromPassword([]byte(c.secret), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("生成 secret 哈希失败: %v", err)
		}
		entries = append(entries, client.Client{
			ClientID: c.id, ClientType: client.TypeConfidential, SecretHash: string(hash),
			Name: c.id, RedirectURIs: c.redirects,
			SkipConsent: true, // 部署者自己的应用: 登录不经同意页 (与现有的登录客户端相同)
		})
	}
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": entries})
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

// s256 PKCE challenge, 按 RFC 7636 §4.2 独立计算 (不借用被测代码里的同名函数)。
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorizeQuery 一个合法的授权请求。
func authorizeQuery(c flowClient, redirectURI, verifier string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {c.id},
		"redirect_uri":          {redirectURI},
		"scope":                 {flowScope},
		"state":                 {"state-123"},
		"nonce":                 {"nonce-123"},
		"code_challenge":        {s256(verifier)},
		"code_challenge_method": {"S256"},
	}
}

func (f *flowFixture) authorize(q url.Values) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
	return w
}

// login 走一遍 /authorize, 再以 userID 的身份完成认证, 返回回调里的授权码。
func (f *flowFixture) login(t *testing.T, q url.Values, userID int64) (code string) {
	t.Helper()
	w := f.authorize(q)
	if w.Code != http.StatusFound {
		t.Fatalf("/authorize 返回 %d, 期望 302 去登录页: %s", w.Code, w.Body.String())
	}
	loc := locationOf(t, w)
	if loc.Path != "/login" {
		t.Fatalf("/authorize 跳到了 %s, 期望 /login (无会话, 一律先去认证)", loc)
	}
	next := loc.Query().Get("next")
	if next != "/authorize?"+q.Encode() {
		t.Fatalf("停车的请求被改动了\n  得到: %s\n  期望: /authorize?%s", next, q.Encode())
	}

	// 上游认证成功后, federation 调的就是这个
	cw := httptest.NewRecorder()
	f.handler.CompleteAuthorize(cw, httptest.NewRequest(http.MethodGet, "/federation/example/callback", nil), next, userID)
	if cw.Code != http.StatusFound {
		t.Fatalf("CompleteAuthorize 返回 %d, 期望 302 回调: %s", cw.Code, cw.Body.String())
	}
	cb := locationOf(t, cw)
	if got := cb.Scheme + "://" + cb.Host + cb.Path; got != q.Get("redirect_uri") {
		t.Fatalf("回调到了 %s, 期望 %s", got, q.Get("redirect_uri"))
	}
	if cb.Query().Get("state") != q.Get("state") {
		t.Errorf("回调的 state = %q, 期望原样回传 %q", cb.Query().Get("state"), q.Get("state"))
	}
	code = cb.Query().Get("code")
	if code == "" {
		t.Fatalf("回调没有带授权码: %s", cb)
	}
	return code
}

// token 调 /token; c 非 nil 时用 client_secret_basic 认证。
func (f *flowFixture) token(form url.Values, c *flowClient) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c != nil {
		r.SetBasicAuth(c.id, c.secret)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func exchangeForm(code, verifier, redirectURI string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirectURI},
	}
}

func refreshForm(refreshToken string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
}

// loginAndExchange 正常登录一次并兑换, 返回三张票。
func (f *flowFixture) loginAndExchange(t *testing.T, c flowClient, userID int64) TokenSet {
	t.Helper()
	code := f.login(t, authorizeQuery(c, c.redirect(), verifierA), userID)
	return mustTokenSet(t, f.token(exchangeForm(code, verifierA, c.redirect()), &c))
}

func mustTokenSet(t *testing.T, w *httptest.ResponseRecorder) TokenSet {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("/token 返回 %d, 期望 200: %s", w.Code, w.Body.String())
	}
	var ts TokenSet
	if err := json.Unmarshal(w.Body.Bytes(), &ts); err != nil {
		t.Fatalf("/token 响应不是合法 JSON: %v", err)
	}
	if ts.IDToken == "" || ts.AccessToken == "" || ts.RefreshToken == "" {
		t.Fatalf("/token 响应缺票: %s", w.Body.String())
	}
	return ts
}

// mustInvalidGrant 断言 /token 以 400 invalid_grant 拒绝 (RFC 6749 §5.2)。
func mustInvalidGrant(t *testing.T, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	mustTokenError(t, w, http.StatusBadRequest, "invalid_grant", why)
}

// mustTokenError 断言 /token 的错误响应 (RFC 6749 §5.2): 状态码与 error 对得上,
// 说明只含规范允许的字符, 且和成功响应一样不许缓存。
func mustTokenError(t *testing.T, w *httptest.ResponseRecorder, status int, code, why string) {
	t.Helper()
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("%s: /token 返回 %d, 响应体不是 JSON: %v", why, w.Code, err)
		return
	}
	if w.Code != status || body.Error != code {
		t.Errorf("%s: /token 返回 %d %q (%s), 期望 %d %s", why, w.Code, body.Error, body.Description, status, code)
	}
	assertProtocolText(t, why+" 的 error_description", body.Description)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: 错误响应的 Cache-Control = %q, 期望 no-store", why, got)
	}
}

// assertProtocolText RFC 6749 §5.2 / §4.1.2.1: error 与 error_description 只能用
// %x20-21 / %x23-5B / %x5D-7E (ASCII 可打印字符, 不含 " 与 \)。
func assertProtocolText(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			t.Errorf("%s 含 RFC 6749 不允许的字符 %q: %q", what, r, s)
			return
		}
	}
}

// verifiedClaims 用测试签名密钥的公钥验签并取出 claims。
func verifiedClaims(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return &flowKey().PublicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired())
	if err != nil {
		t.Fatalf("验签失败: %v", err)
	}
	return claims
}

// headerOf 令牌的 JOSE 头部 (不验签; 调用方另行验签)。
func headerOf(t *testing.T, token string) map[string]any {
	t.Helper()
	tok, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("解析令牌头部失败: %v", err)
	}
	return tok.Header
}

func locationOf(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location 不是合法 URL: %q", w.Header().Get("Location"))
	}
	return u
}

// profileClaims 用户资料类 claim (OIDC Core §5.1 中 email / profile 两组里本服务会发的)。
var profileClaims = []string{"email", "email_verified", "name", "preferred_username", "picture"}

// TestFlow_兑换与刷新 正常路径: 授权码 → 三张票 → 刷新换新 → 旧 refresh 作废。
func TestFlow_兑换与刷新(t *testing.T) {
	f := newFlowFixture(t)
	wantSub := PairwiseSub(appA.id, f.user.InternalID, flowSalt)

	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	ts := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
	if ts.TokenType != "Bearer" || ts.ExpiresIn != int64(time.Hour.Seconds()) {
		t.Errorf("token_type = %q, expires_in = %d; 期望 Bearer 与 access_token 的 TTL", ts.TokenType, ts.ExpiresIn)
	}

	t.Run("id_token", func(t *testing.T) {
		c := verifiedClaims(t, ts.IDToken)
		if typ := headerOf(t, ts.IDToken)["typ"]; typ != "JWT" {
			t.Errorf("id_token 的 typ = %v, 期望 JWT", typ)
		}
		want := map[string]any{
			"iss": testIssuer, "aud": appA.id, "azp": appA.id, "sub": wantSub, "nonce": "nonce-123",
			"email": f.user.Email, "name": f.user.Name,
		}
		for k, v := range want {
			if c[k] != v {
				t.Errorf("id_token 的 %s = %v, 期望 %v", k, c[k], v)
			}
		}
		atHash := sha256.Sum256([]byte(ts.AccessToken))
		if c["at_hash"] != base64.RawURLEncoding.EncodeToString(atHash[:16]) {
			t.Errorf("at_hash 与同一次签发的 access_token 对不上")
		}
	})

	t.Run("access_token", func(t *testing.T) {
		c := verifiedClaims(t, ts.AccessToken)
		want := map[string]any{
			"iss": testIssuer, "aud": testIssuer, "client_id": appA.id, "azp": appA.id,
			"sub": wantSub, "scope": flowScope,
		}
		for k, v := range want {
			if c[k] != v {
				t.Errorf("access_token 的 %s = %v, 期望 %v", k, c[k], v)
			}
		}
		// RFC 9068 §2: 头部 typ 是 at+jwt; jti 必填且每张票不同
		if typ := headerOf(t, ts.AccessToken)["typ"]; typ != "at+jwt" {
			t.Errorf("access_token 的 typ = %v, 期望 at+jwt", typ)
		}
		if jti, _ := c["jti"].(string); jti == "" {
			t.Error("access_token 缺 jti")
		}
		for _, k := range profileClaims {
			if _, ok := c[k]; ok {
				t.Errorf("access_token 带了用户资料 %q —— 资料只走 id_token 与 /userinfo", k)
			}
		}
	})

	t.Run("sub 不是内部标识", func(t *testing.T) {
		if wantSub == f.user.InternalID || strings.Contains(wantSub, f.user.InternalID) {
			t.Error("sub 就是 internal_id —— 下游之间可以比对出同一个人")
		}
	})

	// 刷新: 换出一套新票, sub 不变
	ts2 := mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
	if ts2.RefreshToken == ts.RefreshToken {
		t.Error("刷新后 refresh 没有换新")
	}
	for name, tok := range map[string]string{"id_token": ts2.IDToken, "access_token": ts2.AccessToken} {
		if c := verifiedClaims(t, tok); c["sub"] != wantSub || c["azp"] != appA.id {
			t.Errorf("刷新后的 %s: sub = %v, azp = %v; 期望与首次签发相同", name, c["sub"], c["azp"])
		}
	}
	if verifiedClaims(t, ts2.AccessToken)["jti"] == verifiedClaims(t, ts.AccessToken)["jti"] {
		t.Error("两张 access_token 的 jti 相同")
	}
	// 新 refresh 可以接着滚动 (对照: 下面旧 refresh 被拒不是因为整条链坏了)
	mustTokenSet(t, f.token(refreshForm(ts2.RefreshToken), &appA))
	mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appA), "用过的旧 refresh")
}

// TestTokenResponse_NoStore token 响应装着凭证, 不能被任何中间层缓存 (RFC 6749 §5.1)。
// 与 /jwks 刚好相反: 那边的公钥本来就该被缓存。
func TestTokenResponse_NoStore(t *testing.T) {
	f := newFlowFixture(t)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	exchanged := f.token(exchangeForm(code, verifierA, appA.redirect()), &appA)
	refreshed := f.token(refreshForm(mustTokenSet(t, exchanged).RefreshToken), &appA)
	mustTokenSet(t, refreshed)

	for name, w := range map[string]*httptest.ResponseRecorder{"授权码兑换": exchanged, "刷新": refreshed} {
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s的响应 Cache-Control = %q, 期望 no-store", name, got)
		}
		if got := w.Header().Get("Pragma"); got != "no-cache" {
			t.Errorf("%s的响应 Pragma = %q, 期望 no-cache", name, got)
		}
	}
}

// TestFlow_PKCE不匹配 兑换时出示的 verifier 与签发时的 challenge 对不上。
// 截获授权码的人拿不出 verifier, 这是授权码被截获后的最后一道防线。
func TestFlow_PKCE不匹配(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)

	code := f.login(t, q, f.user.ID)
	mustInvalidGrant(t, f.token(exchangeForm(code, verifierB, appA.redirect()), &appA), "verifier 对不上")

	// 对照: 同样的请求出示正确的 verifier 能兑换
	code = f.login(t, q, f.user.ID)
	mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
}

// TestFlow_PKCE格式不合规 RFC 7636 §4.1: verifier 是 43-128 个 unreserved 字符。
// 这里 challenge 与 verifier 是对得上的, 被拒只能是因为形状。
//
// 错误码是 invalid_request 而不是 invalid_grant: 参数值不合语法属于"请求本身不合规"
// (RFC 6749 §5.2 invalid_request: "includes an unsupported parameter value …
// or is otherwise malformed"); invalid_grant 留给"合规的 verifier 与 challenge
// 对不上"(RFC 7636 §4.6)。
func TestFlow_PKCE格式不合规(t *testing.T) {
	f := newFlowFixture(t)
	exchangeWith := func(verifier string) *httptest.ResponseRecorder {
		code := f.login(t, authorizeQuery(appA, appA.redirect(), verifier), f.user.ID)
		return f.token(exchangeForm(code, verifier, appA.redirect()), &appA)
	}

	for why, verifier := range map[string]string{
		"42 个字符":   strings.Repeat("v", 42),
		"129 个字符":  strings.Repeat("v", 129),
		"含 + 号":    strings.Repeat("v", 42) + "+",
		"含空格":      strings.Repeat("v", 42) + " ",
		"含非 ASCII": strings.Repeat("v", 41) + "é",
	} {
		mustTokenError(t, exchangeWith(verifier), http.StatusBadRequest, "invalid_request", why+"的 verifier")
	}

	// 对照: 两端的边界值、以及字符集里全部四个符号都能兑换
	mustTokenSet(t, exchangeWith(strings.Repeat("v", 43)))
	mustTokenSet(t, exchangeWith(strings.Repeat("v", 128)))
	mustTokenSet(t, exchangeWith("AZaz09-._~"+strings.Repeat("v", 33)))
}

// TestFlow_client不匹配 授权码只能由它签发给的那个 client 兑换。
func TestFlow_client不匹配(t *testing.T) {
	f := newFlowFixture(t)
	q := authorizeQuery(appA, appA.redirect(), verifierA)

	code := f.login(t, q, f.user.ID)
	// appB 自己的认证是合法的, 但这张授权码不是发给它的
	mustInvalidGrant(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appB), "别的 client 来兑换")

	// 对照: 授权码的主人来兑换
	code = f.login(t, q, f.user.ID)
	mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
}

// TestFlow_refresh的client不匹配 refresh 只能由它签发给的那个 client 使用。
func TestFlow_refresh的client不匹配(t *testing.T) {
	f := newFlowFixture(t)
	issued := f.loginAndExchange(t, appA, f.user.ID)
	other := f.loginAndExchange(t, appA, f.user.ID)

	// appB 自己的认证是合法的, 但这张 refresh 不是发给它的
	mustInvalidGrant(t, f.token(refreshForm(issued.RefreshToken), &appB), "别的 client 拿来刷新")

	// 对照: 另一次登录换出的 refresh, 由它的主人来刷新
	mustTokenSet(t, f.token(refreshForm(other.RefreshToken), &appA))
}

// TestFlow_回调地址不匹配 兑换时的 redirect_uri 必须与签发时一致 (RFC 6749 §4.1.3)。
func TestFlow_回调地址不匹配(t *testing.T) {
	f := newFlowFixture(t)
	other := appA.redirects[1] // 同一个 client 的另一条已登记回调

	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	mustInvalidGrant(t, f.token(exchangeForm(code, verifierA, other), &appA), "换成另一条已登记的回调")

	// 授权请求带了回调, 兑换时就必须带 (RFC 6749 §4.1.3); 空值等同未提供 (§3.2) ⇒ 缺必填参数
	code = f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	mustTokenError(t, f.token(exchangeForm(code, verifierA, ""), &appA), http.StatusBadRequest, "invalid_request", "兑换时不带回调")

	// 对照: 用另一条回调发起, 兑换时也用它
	code = f.login(t, authorizeQuery(appA, other, verifierA), f.user.ID)
	mustTokenSet(t, f.token(exchangeForm(code, verifierA, other), &appA))
}

// TestFlow_封禁用户不能刷新 封禁之后拿旧 refresh 来刷新必须被拒, 并且是 400 而不是 500:
// 500 会让下游当成服务故障去重试, 而不是把用户送回登录。
func TestFlow_封禁用户不能刷新(t *testing.T) {
	f := newFlowFixture(t)
	ts := f.loginAndExchange(t, appA, f.user.ID)

	// 对照: 封禁之前可以刷新
	ts = mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))

	f.users.setStatus(f.user.ID, account.StatusBanned)
	mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appA), "封禁用户刷新")
}

// TestFlow_授权码重放 同一张授权码第二次兑换被拒, 并且第一次换出的 refresh 一起作废:
// 授权码被用了两次, 说明它落到了第二个人手里, 两套票分不清谁是谁的。
func TestFlow_授权码重放(t *testing.T) {
	f := newFlowFixture(t)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	first := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
	other := f.loginAndExchange(t, appA, f.user.ID)

	mustInvalidGrant(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), "授权码第二次兑换")
	mustInvalidGrant(t, f.token(refreshForm(first.RefreshToken), &appA), "重放的授权码第一次换出的 refresh")

	// 对照: 另一次登录换出的 refresh 不受牵连
	mustTokenSet(t, f.token(refreshForm(other.RefreshToken), &appA))
}

// TestFlow_refresh重放 用过的 refresh 再出现, 整条链一起作废 —— 包括合法方手里那张新的。
func TestFlow_refresh重放(t *testing.T) {
	f := newFlowFixture(t)
	first := f.loginAndExchange(t, appA, f.user.ID)
	other := f.loginAndExchange(t, appA, f.user.ID)
	second := mustTokenSet(t, f.token(refreshForm(first.RefreshToken), &appA))

	mustInvalidGrant(t, f.token(refreshForm(first.RefreshToken), &appA), "用过的 refresh 再次出现")
	mustInvalidGrant(t, f.token(refreshForm(second.RefreshToken), &appA), "同一条链上滚动出的新 refresh")

	// 对照: 另一次登录的链不受牵连
	mustTokenSet(t, f.token(refreshForm(other.RefreshToken), &appA))
}

// TestAuthorize_无法确认回调地址时不跳转 client 未注册、或回调不在它的白名单里时,
// 错误只能在本站显示 —— 跳过去就是开放重定向。
func TestAuthorize_无法确认回调地址时不跳转(t *testing.T) {
	f := newFlowFixture(t)

	// 对照: 已注册的 client 与白名单内的回调, 正常去登录页
	if w := f.authorize(authorizeQuery(appA, appA.redirect(), verifierA)); w.Code != http.StatusFound || locationOf(t, w).Path != "/login" {
		t.Fatalf("合法请求返回 %d → %q, 期望 302 /login", w.Code, w.Header().Get("Location"))
	}

	unknown := authorizeQuery(flowClient{id: "unknown-app"}, appA.redirect(), verifierA)
	notListed := authorizeQuery(appA, "https://evil.example.test/cb", verifierA)
	otherClients := authorizeQuery(appA, appB.redirect(), verifierA)
	// 参数重复时不知道该信哪一个: 即使每个值单独看都合法, 也不跳
	dupRedirect := authorizeQuery(appA, appA.redirect(), verifierA)
	dupRedirect.Add("redirect_uri", appA.redirects[1])
	dupClient := authorizeQuery(appA, appA.redirect(), verifierA)
	dupClient.Add("client_id", appA.id)
	for name, q := range map[string]url.Values{
		"未注册的 client":         unknown,
		"回调不在白名单":             notListed,
		"回调属于另一个 client 的白名单": otherClients,
		"redirect_uri 重复":     dupRedirect,
		"client_id 重复":        dupClient,
	} {
		w := f.authorize(q)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: 返回 %d, 期望 400", name, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Errorf("%s: 跳到了 %q —— 无法确认归属的地址一律不跳", name, loc)
		}
	}
}

// TestAuthorize_可确认回调地址时把错误送回 client 与回调都核实过之后, 其余参数错误
// 按 RFC 6749 §4.1.2.1 带着 error 与原样的 state 302 回调, 让下游知道发生了什么。
func TestAuthorize_可确认回调地址时把错误送回(t *testing.T) {
	f := newFlowFixture(t)
	cases := []struct {
		name, wantError string
		mutate          func(url.Values)
	}{
		{"缺 PKCE", ErrCodeInvalidRequest, func(q url.Values) { q.Del("code_challenge") }},
		{"PKCE 方法不是 S256", ErrCodeInvalidRequest, func(q url.Values) { q.Set("code_challenge_method", "plain") }},
		{"response_type 不是 code", ErrCodeUnsupportedRespType, func(q url.Values) { q.Set("response_type", "token") }},
		{"scope 不含 openid", ErrCodeInvalidScope, func(q url.Values) { q.Set("scope", "email profile") }},
		{"scope 超过授权记录的列宽", ErrCodeInvalidScope, func(q url.Values) {
			q.Set("scope", "openid "+strings.Repeat("x", resource.MaxScopeLength))
		}},
		{"要求静默认证", ErrCodeLoginRequired, func(q url.Values) { q.Set("prompt", "none") }},
		{"code_challenge 不是 43 个字符", ErrCodeInvalidRequest, func(q url.Values) { q.Set("code_challenge", q.Get("code_challenge")[:42]) }},
		{"code_challenge 含 base64url 以外的字符", ErrCodeInvalidRequest, func(q url.Values) {
			q.Set("code_challenge", "+"+q.Get("code_challenge")[1:])
		}},
		{"state 重复", ErrCodeInvalidRequest, func(q url.Values) { q.Add("state", "state-123") }},
		{"scope 重复", ErrCodeInvalidRequest, func(q url.Values) { q.Add("scope", "openid") }},
		{"带请求对象 request", ErrCodeRequestNotSupported, func(q url.Values) { q.Set("request", "eyJhbGciOiJub25lIn0.e30.") }},
		{"带请求对象 request_uri", ErrCodeRequestURINotSupp, func(q url.Values) { q.Set("request_uri", "https://app.example.test/req") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := authorizeQuery(appA, appA.redirect(), verifierA)
			c.mutate(q)
			w := f.authorize(q)
			if w.Code != http.StatusFound {
				t.Fatalf("返回 %d, 期望 302 回调", w.Code)
			}
			loc := locationOf(t, w)
			if got := loc.Scheme + "://" + loc.Host + loc.Path; got != appA.redirect() {
				t.Fatalf("跳到了 %s, 期望回调 %s", got, appA.redirect())
			}
			if loc.Query().Get("error") != c.wantError {
				t.Errorf("error = %q, 期望 %q", loc.Query().Get("error"), c.wantError)
			}
			if loc.Query().Get("state") != q.Get("state") {
				t.Errorf("state = %q, 期望原样回传", loc.Query().Get("state"))
			}
			if loc.Query().Has("code") {
				t.Error("出错的请求却带回了授权码")
			}
			assertProtocolText(t, "error_description", loc.Query().Get("error_description"))
		})
	}
}

// TestFlow_核对不通过不消费凭证 归属与 PKCE 在消费之前核对: 没通过的请求不烧掉凭证,
// 合法客户端随后带对参数重试照常成功, 不会被当成重放 (也不撤销它的令牌家族)。
func TestFlow_核对不通过不消费凭证(t *testing.T) {
	f := newFlowFixture(t)

	t.Run("授权码", func(t *testing.T) {
		code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
		mustInvalidGrant(t, f.token(exchangeForm(code, verifierB, appA.redirect()), &appA), "verifier 对不上")
		mustInvalidGrant(t, f.token(exchangeForm(code, verifierA, appA.redirects[1]), &appA), "回调地址对不上")
		mustInvalidGrant(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appB), "别的 client 来兑换")

		ts := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
		// 换出的 refresh 能用: 上面几次失败没有被记成重放而撤销这一家
		mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
	})

	t.Run("refresh", func(t *testing.T) {
		ts := f.loginAndExchange(t, appA, f.user.ID)
		mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appB), "别的 client 拿来刷新")
		next := mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
		mustTokenSet(t, f.token(refreshForm(next.RefreshToken), &appA))
	})
}

// TestFlow_auth_time 是最初那次认证的时刻, 刷新时沿用 (OIDC Core §2、§12.2)。
//
// 把登记的认证时刻改到两小时前: 兑换与刷新签出的 id_token 都必须带它,
// 而不是签发的时刻 —— 否则一条滚动了很久的链每次刷新都声称"刚刚认证过"。
func TestFlow_auth_time(t *testing.T) {
	store := newMemGrantStore()
	f := newFlowFixtureWith(t, store)

	before := time.Now().Truncate(time.Second)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	recorded := store.codes[hashOpaque(code)].AuthTime
	if recorded == nil || recorded.Before(before) || recorded.After(time.Now()) {
		t.Fatalf("签发授权码时记下的认证时刻 = %v, 期望在登录前后之间", recorded)
	}

	authTime := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	store.codes[hashOpaque(code)].AuthTime = &authTime
	ts := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
	if got := verifiedClaims(t, ts.IDToken)["auth_time"]; got != float64(authTime.Unix()) {
		t.Errorf("兑换签出的 auth_time = %v, 期望登记的 %d", got, authTime.Unix())
	}

	refreshed := mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
	c := verifiedClaims(t, refreshed.IDToken)
	if c["auth_time"] != float64(authTime.Unix()) {
		t.Errorf("刷新签出的 auth_time = %v, 期望沿用最初的 %d (iat = %v)", c["auth_time"], authTime.Unix(), c["iat"])
	}
}

// TestFlow_认证时刻未知时不下发auth_time 没有登记认证时刻的记录 (这项出现之前签发的):
// 不编一个时间, id_token 不带 auth_time。
func TestFlow_认证时刻未知时不下发auth_time(t *testing.T) {
	store := newMemGrantStore()
	f := newFlowFixtureWith(t, store)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	store.codes[hashOpaque(code)].AuthTime = nil

	ts := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
	if v, ok := verifiedClaims(t, ts.IDToken)["auth_time"]; ok {
		t.Errorf("兑换签出的 id_token 带了 auth_time = %v, 期望不带", v)
	}
	// 对照: 同一个 id_token 里别的 claim 照常
	if verifiedClaims(t, ts.IDToken)["sub"] == nil {
		t.Error("id_token 缺 sub, 装置不对")
	}
}

// TestFlow_只在申请offline_access时签refresh OIDC Core §11: refresh 属于 offline_access
// 这项授权。没申请就不签, 响应里也不出现 refresh_token 字段。
func TestFlow_只在申请offline_access时签refresh(t *testing.T) {
	store := newMemGrantStore()
	f := newFlowFixtureWith(t, store)
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	q.Set("scope", "openid email profile")

	code := f.login(t, q, f.user.ID)
	w := f.token(exchangeForm(code, verifierA, appA.redirect()), &appA)
	if w.Code != http.StatusOK {
		t.Fatalf("/token 返回 %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是 JSON: %v", err)
	}
	if _, ok := body["refresh_token"]; ok {
		t.Errorf("没申请 offline_access 却签了 refresh: %v", body["refresh_token"])
	}
	if body["id_token"] == nil || body["access_token"] == nil {
		t.Errorf("id_token 与 access_token 照常签发, 实际响应 = %v", body)
	}
	if n := len(store.refreshes); n != 0 {
		t.Errorf("存储里有 %d 张 refresh, 期望 0", n)
	}

	// 对照: 申请了 offline_access 就签, 滚动刷新时也照样续签
	ts := f.loginAndExchange(t, appA, f.user.ID)
	mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
}

// TestFlow_refresh总寿命 一条链从第一次签发起最多活 RefreshMaxLifetime; 滚动只续单张,
// 不续整条链。到期后刷新被拒 (invalid_grant), 用户重新登录。
func TestFlow_refresh总寿命(t *testing.T) {
	store := newMemGrantStore()
	f := newFlowFixtureWith(t, store)
	record := func(token string) *RefreshToken { return store.refreshes[hashOpaque(token)] }
	ago := func(d time.Duration) *time.Time { at := time.Now().Add(-d).Truncate(time.Second); return &at }

	ts := f.loginAndExchange(t, appA, f.user.ID)
	first := record(ts.RefreshToken)
	if first.FamilyStartedAt == nil || time.Since(*first.FamilyStartedAt) > time.Minute {
		t.Fatalf("新链的起点 = %v, 期望兑换的时刻", first.FamilyStartedAt)
	}

	t.Run("差一小时到期: 照常刷新, 新的一张不越过链的终点", func(t *testing.T) {
		first.FamilyStartedAt = ago(flowRefreshMaxLifetime - time.Hour)
		next := mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
		rt := record(next.RefreshToken)
		end := first.FamilyStartedAt.Add(flowRefreshMaxLifetime)
		if rt.FamilyStartedAt == nil || !rt.FamilyStartedAt.Equal(*first.FamilyStartedAt) {
			t.Errorf("滚动后的链起点 = %v, 期望继承 %v", rt.FamilyStartedAt, first.FamilyStartedAt)
		}
		if !rt.ExpiresAt.Equal(end) {
			t.Errorf("新的一张到期于 %v, 期望截在链的终点 %v (而不是再续 30 天)", rt.ExpiresAt, end)
		}
		ts = next
	})

	t.Run("超过总寿命: 刷新被拒", func(t *testing.T) {
		record(ts.RefreshToken).FamilyStartedAt = ago(flowRefreshMaxLifetime + time.Minute)
		mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appA), "超过总寿命的链")
		// 被拒的是这条链本身, 不是重放: 再出示一次仍是同样的拒绝, 别的链不受影响
		mustInvalidGrant(t, f.token(refreshForm(ts.RefreshToken), &appA), "再出示一次")
		mustTokenSet(t, f.token(refreshForm(f.loginAndExchange(t, appA, f.user.ID).RefreshToken), &appA))
	})

	t.Run("起点未知 (这项出现之前签发的): 按已到期处理", func(t *testing.T) {
		legacy := f.loginAndExchange(t, appA, f.user.ID)
		record(legacy.RefreshToken).FamilyStartedAt = nil
		mustInvalidGrant(t, f.token(refreshForm(legacy.RefreshToken), &appA), "起点未知的链")
	})
}
