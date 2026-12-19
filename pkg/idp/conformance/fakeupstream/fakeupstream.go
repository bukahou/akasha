// Package fakeupstream 测试用的上游 OIDC 服务 (发现文档、公钥集、授权端点、令牌端点), 只给测试用。
//
// 宿主跑黑盒套件 (conformance) 时, 用户要先经上游登录; 这里的上游不显示页面: 测试先用 Approve 指定
// 这一趟 (按 state) 登录的人, 浏览器到了授权端点就直接带着授权码回到宿主的回调。
package fakeupstream

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"

	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// Server 上游 OIDC 服务。令牌端点核对客户端凭证、回调地址与 PKCE (S256), 授权码只能用一次;
// 签出的 id_token 带授权时的 nonce, sub 是测试用户的 Key, 另有邮箱、名字、头像。
type Server struct {
	// URL 上游的 issuer (也是发现文档的根)
	URL string
	// ClientID / ClientSecret 宿主在这个上游登记的客户端 (宿主的上游配置填它们)
	ClientID     string
	ClientSecret string

	srv *httptest.Server
	key *rsa.PrivateKey

	mu       sync.Mutex
	approved map[string]conformance.TestUser // state → 这一趟登录的人
	grants   map[string]fakeGrant            // 授权码 → 签发依据
}

type fakeGrant struct {
	user                          conformance.TestUser
	nonce, challenge, redirectURI string
}

const kid = "fake-upstream"

// New 起一个上游 (测试结束时关掉)。
func New(t testing.TB) *Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	u := &Server{
		key: key, ClientID: "embedded-upstream-client", ClientSecret: rand.Text(),
		approved: map[string]conformance.TestUser{}, grants: map[string]fakeGrant{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                u.srv.URL,
			"authorization_endpoint":                u.srv.URL + "/authorize",
			"token_endpoint":                        u.srv.URL + "/token",
			"jwks_uri":                              u.srv.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig",
		}}})
	})
	mux.HandleFunc("GET /authorize", u.authorize)
	mux.HandleFunc("POST /token", u.token)
	u.srv = httptest.NewServer(mux)
	u.URL = u.srv.URL
	t.Cleanup(u.srv.Close)
	return u
}

// Approve 指定这一趟往返 (state: 宿主带去上游授权端点的 state) 登录的人。
func (u *Server) Approve(state string, user conformance.TestUser) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.approved[state] = user
}

func (u *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != u.ClientID || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		http.Error(w, "unexpected authorization request", http.StatusBadRequest)
		return
	}
	u.mu.Lock()
	user, ok := u.approved[q.Get("state")]
	delete(u.approved, q.Get("state"))
	code := rand.Text()
	if ok {
		u.grants[code] = fakeGrant{user: user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
	}
	u.mu.Unlock()
	if !ok {
		http.Error(w, "no user approved for this state", http.StatusBadRequest)
		return
	}
	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	cq := cb.Query()
	cq.Set("code", code)
	cq.Set("state", q.Get("state"))
	cb.RawQuery = cq.Encode()
	http.Redirect(w, r, cb.String(), http.StatusFound)
}

func (u *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if user, pass, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(user)
		secret, _ = url.QueryUnescape(pass)
	}
	if id != u.ClientID || secret != u.ClientSecret {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	u.mu.Lock()
	g, ok := u.grants[r.PostForm.Get("code")]
	delete(u.grants, r.PostForm.Get("code"))
	u.mu.Unlock()
	if r.PostForm.Get("grant_type") != "authorization_code" || !ok || g.redirectURI != r.PostForm.Get("redirect_uri") ||
		oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) != g.challenge {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": u.srv.URL, "aud": u.ClientID, "sub": g.user.Key, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"nonce": g.nonce, "email": g.user.Email, "email_verified": true, "name": g.user.Name, "picture": g.user.Picture,
	})
	tok.Header["kid"] = kid
	idToken, err := tok.SignedString(u.key)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": "fake-upstream-access-token", "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// 写失败时对方读到的是不完整的 JSON, 在它那一侧失败
	_ = json.NewEncoder(w).Encode(v)
}
