package federation

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// fakeUpstream 一个本地的 OIDC 上游: 发现文档、JWKS、令牌端点。不连真实 Google。
//
// 令牌端点按 RFC 7636 核对 PKCE: 只有兑换时出示的 verifier 的 S256 等于授权时发来的
// challenge, 才签 id_token —— 往返中 verifier 传丢或算错, 兑换就失败。
// id_token 里的 nonce 是授权时发来的那个 (由 sawAuthURL 记下)。
type fakeUpstream struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu sync.Mutex
	// discoveryDown 为真时发现文档回 503
	discoveryDown bool
	discoveryHits int
	// discovery 改发现文档的内容; nil = 不改
	discovery func(doc map[string]any)
	// tokenFails 为真时令牌端点回 400 (在核对完 PKCE 之后)
	tokenFails bool
	// wrongNonce 为真时 id_token 里放一个对不上的 nonce
	wrongNonce bool
	// 授权时发来的 (sawAuthURL 记下)
	nonce, challenge string
	// 令牌端点最近一次收到的 verifier 是否与 challenge 对得上
	verifierMatched bool
	tokenHits       int

	identity struct{ subject, email, name, picture string }
	// bareIDToken 为真时 id_token 里不放邮箱、名字、头像 (只在 /userinfo 里给)
	bareIDToken bool
	// userinfoDown 为真时 /userinfo 回 503
	userinfoDown bool
	userinfoHits int
}

const fakeUpstreamClientID = "akasha-test-client"

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpstream{key: key}
	u.identity.subject = "upstream-subject-1"
	u.identity.email = "someone@example.test"
	u.identity.name = "Fake Upstream User"
	u.identity.picture = "https://img.example.test/a.png"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u.mu.Lock()
		u.discoveryHits++
		down, change := u.discoveryDown, u.discovery
		u.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		doc := map[string]any{
			"issuer":                                u.srv.URL,
			"authorization_endpoint":                u.srv.URL + "/auth",
			"token_endpoint":                        u.srv.URL + "/token",
			"jwks_uri":                              u.srv.URL + "/jwks",
			"userinfo_endpoint":                     u.srv.URL + "/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		if change != nil {
			change(doc)
		}
		writeFakeJSON(t, w, doc)
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, _ *http.Request) {
		u.mu.Lock()
		u.userinfoHits++
		down, id := u.userinfoDown, u.identity
		u.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeFakeJSON(t, w, map[string]any{"sub": id.subject, "email": id.email, "email_verified": true, "name": id.name, "picture": id.picture})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeFakeJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "fake-key",
			"n": b64url(key.N.Bytes()),
			"e": b64url(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		u.mu.Lock()
		u.tokenHits++
		u.verifierMatched = u.challenge != "" &&
			oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) == u.challenge
		matched, fails, nonce := u.verifierMatched, u.tokenFails, u.nonce
		if u.wrongNonce {
			nonce = "not-the-nonce-that-was-sent"
		}
		u.mu.Unlock()
		if !matched || fails {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		writeFakeJSON(t, w, map[string]any{
			"access_token": "opaque-upstream-access-token",
			"token_type":   "Bearer",
			"expires_in":   60,
			"id_token":     u.signIDToken(t, nonce),
		})
	})
	u.srv = httptest.NewServer(mux)
	t.Cleanup(u.srv.Close)
	return u
}

// sawAuthURL 记下发往上游授权页的 nonce 与 PKCE challenge (浏览器去了上游授权页)。
func (u *fakeUpstream) sawAuthURL(t *testing.T, authURL string) url.Values {
	t.Helper()
	loc, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("上游授权页地址无法解析: %q", authURL)
	}
	q := loc.Query()
	u.mu.Lock()
	u.nonce, u.challenge = q.Get("nonce"), q.Get("code_challenge")
	u.mu.Unlock()
	return q
}

// set 在锁内改假上游的行为开关 (它的 handler 跑在另一个 goroutine 里)。
func (u *fakeUpstream) set(change func(u *fakeUpstream)) {
	u.mu.Lock()
	change(u)
	u.mu.Unlock()
}

func (u *fakeUpstream) setDiscoveryDown(down bool) {
	u.set(func(u *fakeUpstream) { u.discoveryDown = down })
}

// lastVerifierMatched 令牌端点最近一次收到的 verifier 是否与 challenge 对得上。
func (u *fakeUpstream) lastVerifierMatched() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.verifierMatched
}

func (u *fakeUpstream) hits() (discovery, token int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.discoveryHits, u.tokenHits
}

func (u *fakeUpstream) signIDToken(t *testing.T, nonce string) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "fake-key", "typ": "JWT"})
	now := time.Now()
	u.mu.Lock()
	id, bare := u.identity, u.bareIDToken
	u.mu.Unlock()
	content := map[string]any{
		"iss": u.srv.URL, "aud": fakeUpstreamClientID, "sub": id.subject,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	}
	if !bare {
		content["email"], content["email_verified"], content["name"], content["picture"] = id.email, true, id.name, id.picture
	}
	claims, _ := json.Marshal(content)
	input := b64url(header) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, u.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Error(err)
	}
	return input + "." + b64url(sig)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func writeFakeJSON(t *testing.T, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("假上游写响应失败: %v", err)
	}
}

// testCookieSecret 测试用的状态 cookie 密钥, 不是任何环境的值。
const testCookieSecret = "federation-test-secret-not-a-real-salt"

// newTestProvider 接上假上游的 OIDCProvider (名字 fake, prompt 按 Google 的翻译)。
// 不取发现文档 —— 要用时调 Discover。
func newTestProvider(t *testing.T, up *fakeUpstream, safeNext func(string) bool, secure bool) *OIDCProvider {
	t.Helper()
	redirectURL, err := CallbackURL("https://akasha.example.test", "fake")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newOIDCProvider(oidcSettings{
		name:         "fake",
		issuerURL:    up.srv.URL,
		redirectURL:  redirectURL,
		clientID:     fakeUpstreamClientID,
		clientSecret: "client-secret-not-real",
		scopes:       []string{"openid", "email", "profile"},
		prompt:       googlePrompt,
		cookieSecret: testCookieSecret,
		cookieSecure: secure,
		flowTTL:      10 * time.Minute,
		safeNext:     safeNext,
	})
	if err != nil {
		t.Fatalf("构造上游失败: %v", err)
	}
	return p
}

// discardResponse 只为拿到 Begin 的返回值: 响应头丢掉。
type discardResponse struct{}

func (discardResponse) Header() http.Header         { return http.Header{} }
func (discardResponse) Write(b []byte) (int, error) { return len(b), nil }
func (discardResponse) WriteHeader(int)             {}
