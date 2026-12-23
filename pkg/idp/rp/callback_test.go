package rp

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
)

// fakeIssuer 一个最小的 OIDC provider: discovery、JWKS、token 端点。
//
// 只为让 Callback 走到 OnAuthenticated 之后的那段代码 —— 跳转地址的处理在
// 换票验签之后, 不走通整条链路就测不到它。
type fakeIssuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu        sync.Mutex
	nonce     string // 由测试从 Start 的跳转地址里取出, token 端点签进 id_token
	tokenHits int    // token 端点被调了几次

	// 以下在发起登录之前设好; nil = 不改
	discovery func(doc map[string]any)    // 改发现文档
	claims    func(claims map[string]any) // 改 id_token 的内容
	userinfo  http.HandlerFunc            // /userinfo 的行为 (发现文档里要另加这个端点)
}

// fakeAccessToken token 端点签出的 access token。
const fakeAccessToken = "opaque-access-token"

const (
	fakeClientID = "rp-test"
	fakeKid      = "test-key"
)

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fi := &fakeIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                                fi.srv.URL,
			"authorization_endpoint":                fi.srv.URL + "/auth",
			"token_endpoint":                        fi.srv.URL + "/token",
			"jwks_uri":                              fi.srv.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"pairwise"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		if fi.discovery != nil {
			fi.discovery(doc)
		}
		writeTestJSON(t, w, doc)
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) { fi.userinfo(w, r) })
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": fakeKid,
			"n": b64(key.N.Bytes()),
			"e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		fi.mu.Lock()
		nonce := fi.nonce
		fi.tokenHits++
		fi.mu.Unlock()
		writeTestJSON(t, w, map[string]any{
			"access_token": fakeAccessToken,
			"token_type":   "Bearer",
			"expires_in":   60,
			"id_token":     fi.signIDToken(t, nonce),
		})
	})
	fi.srv = httptest.NewServer(mux)
	t.Cleanup(fi.srv.Close)
	return fi
}

func (fi *fakeIssuer) signIDToken(t *testing.T, nonce string) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": fakeKid, "typ": "JWT"})
	now := time.Now()
	content := map[string]any{
		"iss": fi.srv.URL, "aud": fakeClientID, "sub": "subject-1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	}
	if fi.claims != nil {
		fi.claims(content)
	}
	claims, _ := json.Marshal(content)
	input := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, fi.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Error(err)
	}
	return input + "." + b64(sig)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func writeTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("假 provider 写响应失败: %v", err)
	}
}

// failure 记录 OnError 收到的内容。called=false 说明失败分支没走。
type failure struct {
	called       bool
	reason, next string
}

// newTestFlow 接上 fakeIssuer 的 Flow; OnAuthenticated 固定返回 redirectTo。
func newTestFlow(t *testing.T, fi *fakeIssuer, redirectTo string) (*Flow, *failure) {
	t.Helper()
	got := &failure{}
	f, err := New(t.Context(), Config{
		IssuerURL:    fi.srv.URL,
		ClientID:     fakeClientID,
		ClientSecret: "client-secret-not-real",
		RedirectURL:  "https://rp.example/cb",
		CookieSecret: "cookie-secret-not-a-real-key",
		OnAuthenticated: func(http.ResponseWriter, *http.Request, Result) (string, error) {
			return redirectTo, nil
		},
		OnError: func(w http.ResponseWriter, _ *http.Request, reason, next string) {
			got.called, got.reason, got.next = true, reason, next
			w.WriteHeader(http.StatusBadRequest)
		},
	})
	if err != nil {
		t.Fatalf("构造 Flow 失败: %v", err)
	}
	return f, got
}

// start 走一遍 Start, 返回 provider 收到的 state, 以及带着状态 cookie 的回调请求构造器。
func start(t *testing.T, f *Flow, fi *fakeIssuer, next string) (state string, callback func(query url.Values) *http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	f.Start(w, httptest.NewRequest(http.MethodGet, "/start?next="+url.QueryEscape(next), nil))
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Start 的跳转地址无法解析: %v", err)
	}
	q := loc.Query()
	fi.mu.Lock()
	fi.nonce = q.Get("nonce")
	fi.mu.Unlock()

	cookies := w.Result().Cookies()
	return q.Get("state"), func(query url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/cb?"+query.Encode(), nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		return r
	}
}

// TestCallback_跳转地址先解析再写出 OnAuthenticated 返回的地址由库自己 302 出去。
//
// 带控制字符的地址 url.Parse 会拒绝, 而 http.Redirect 在解析失败时不做任何清理、
// 原样写进 Location; 浏览器再删掉制表符, "/\t/evil" 就成了 "//evil"。
// 所以解析不了的地址走失败分支, 不写进 Location。
func TestCallback_跳转地址先解析再写出(t *testing.T) {
	fi := newFakeIssuer(t)

	// 阳性对照: 合法地址照常跳转 —— 证明下面的"被拦"不是因为整条链路没走通
	for _, target := range []string{"/app/home", "https://rp.example/app", "rp-native://callback?ok=1"} {
		f, got := newTestFlow(t, fi, target)
		state, callback := start(t, f, fi, "/app/home")
		w := httptest.NewRecorder()
		f.Callback(w, callback(url.Values{"state": {state}, "code": {"c"}}))
		if got.called {
			t.Fatalf("%q: 合法地址走了失败分支 (reason=%s)", target, got.reason)
		}
		if w.Code != http.StatusFound || w.Header().Get("Location") != target {
			t.Fatalf("%q: 期望 302 到原地址, 实际 %d %q", target, w.Code, w.Header().Get("Location"))
		}
	}

	for _, target := range []string{"/\t/evil.example", "/\n/evil.example", "/\t\\evil.example", "https://rp.example/\x00"} {
		f, got := newTestFlow(t, fi, target)
		state, callback := start(t, f, fi, "/app/home")
		w := httptest.NewRecorder()
		f.Callback(w, callback(url.Values{"state": {state}, "code": {"c"}}))
		if loc := w.Header().Get("Location"); loc != "" {
			t.Errorf("%q: 解析不了的地址被写进了 Location: %q", target, loc)
		}
		if !got.called || got.reason != ReasonApplication {
			t.Errorf("%q: 期望走失败分支 %q, 实际 called=%v reason=%q", target, ReasonApplication, got.called, got.reason)
		}
		if got.next != "/app/home" {
			t.Errorf("%q: 失败分支丢了 next: %q", target, got.next)
		}
	}
}

// TestCallback_上游错误分类 只有 access_denied 是"用户取消"。
//
// 其余错误 (provider 故障、请求参数被拒……) 归为上游失败: 调用方据此给出
// "稍后重试"而不是"你取消了登录" —— 后者会让用户以为是自己点错了。
// 两种结局都要把 next 带回去, 原生客户端靠它收到回调。
func TestCallback_上游错误分类(t *testing.T) {
	fi := newFakeIssuer(t)
	cases := map[string]string{
		"access_denied":           ReasonCancelled,
		"server_error":            ReasonUpstream,
		"temporarily_unavailable": ReasonUpstream,
		"invalid_request":         ReasonUpstream,
		"invalid_scope":           ReasonUpstream,
		"login_required":          ReasonUpstream,
	}
	for code, want := range cases {
		f, got := newTestFlow(t, fi, "/unused")
		state, callback := start(t, f, fi, "/app/home")
		f.Callback(httptest.NewRecorder(), callback(url.Values{"state": {state}, "error": {code}}))
		if !got.called || got.reason != want {
			t.Errorf("error=%s: 期望 reason=%q, 实际 called=%v reason=%q", code, want, got.called, got.reason)
		}
		if got.next != "/app/home" {
			t.Errorf("error=%s: next 没有带回: %q", code, got.next)
		}
	}
}
