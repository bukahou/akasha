package sociallogin

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 端到端的测试宿主: 一个假应用把第三方登录入口挂在 /auth 下, 用户经假上游 (conformance/fakeupstream, 协议部分走真实的
// rp: 状态 cookie、PKCE、nonce、验 id_token 都是真的) 登录; 应用的两个钩子只记下收到的东西。

const (
	testMount    = "/auth"
	testUpstream = "fake"
	// notAdmittedPrefix 上游编号以它开头的新身份, 应用的准入不放行
	notAdmittedPrefix = "not-admitted-"
)

// testSecret 往返 cookie 的密钥 (测试用, 不是任何环境的值)。
var testSecret = strings.Repeat("social-login-test-secret/", 2)

// countingStore 内存账号存储, 另数建号的次数 (「什么都没建」要看它)。
type countingStore struct {
	*account.MemoryStore
	creates atomic.Int32
}

func (s *countingStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	s.creates.Add(1)
	return s.MemoryStore.CreateUserWithIdentity(ctx, u, fi)
}

// harness 一个装好第三方登录入口的假应用。
type harness struct {
	social   *SocialLogin
	up       *fakeupstream.Server
	accounts *countingStore
	base     string
	logs     *lockedBuffer

	mu       sync.Mutex
	signIns  []federation.UpstreamSignIn
	failures []federation.UpstreamFailure
	events   []audit.Event
}

func newHarness(t *testing.T, configure ...func(h *harness, c *Config)) *harness {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	h := &harness{
		up:       fakeupstream.New(t),
		accounts: &countingStore{MemoryStore: account.NewMemoryStore()},
		base:     "http://" + srv.Listener.Addr().String(),
		logs:     &lockedBuffer{},
	}
	cfg := Config{
		PublicURL: h.base,
		Mount:     testMount,
		Secret:    testSecret,
		Upstreams: []federation.OIDCUpstream{{
			Name: testUpstream, IdentityKey: h.up.URL, IssuerURL: h.up.URL, ClientID: h.up.ClientID, ClientSecret: h.up.ClientSecret,
		}},
		Accounts: h.accounts,
		Policy: account.Policy{Admit: func(_ context.Context, id account.UpstreamIdentity) bool {
			return !strings.HasPrefix(id.Subject, notAdmittedPrefix)
		}},
		AfterSignIn: func(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
			h.mu.Lock()
			h.signIns = append(h.signIns, s)
			h.mu.Unlock()
			http.Redirect(w, r, "/app/signed-in?next="+url.QueryEscape(s.Next), http.StatusFound)
		},
		Failed: func(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
			h.mu.Lock()
			h.failures = append(h.failures, f)
			h.mu.Unlock()
			http.Error(w, "sign-in failed: "+f.Reason, http.StatusForbidden)
		},
		Deletion: DeletionConfig{Eraser: h.accounts},
		Events: func(_ context.Context, e audit.Event) {
			h.mu.Lock()
			h.events = append(h.events, e)
			h.mu.Unlock()
		},
		Logger: slog.New(slog.NewJSONHandler(h.logs, nil)),
	}
	for _, c := range configure {
		c(h, &cfg)
	}
	social, err := NewSocialLogin(cfg)
	if err != nil {
		t.Fatalf("装配第三方登录入口失败: %v", err)
	}
	h.social = social
	mux := http.NewServeMux()
	social.Register(mux)
	srv.Config.Handler = mux
	srv.Start()
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := social.DiscoverUpstream(ctx, testUpstream); err != nil {
		t.Fatalf("取假上游的发现文档失败: %v", err)
	}
	return h
}

// newUser 一个每次都不同的上游用户。
func newUser(prefix string) conformance.TestUser {
	key := prefix + rand.Text()
	return conformance.TestUser{Key: key, Email: strings.ToLower(key) + "@example.test", Name: "Social " + key,
		Picture: "https://img.example.test/" + key + ".png"}
}

// startPath 出发端点的本站路径, next 原样放进查询串 (不经 StartURL 的过滤)。
func startPath(next string) string {
	return testMount + "/federation/" + testUpstream + "/start?next=" + url.QueryEscape(next)
}

// toUpstream 浏览器打开出发端点: 种下往返 cookie, 被送去上游的授权页。
func (h *harness) toUpstream(t *testing.T, b *conformance.Browser, path string) *url.URL {
	t.Helper()
	loc := conformance.MustLocation(t, b.Get(t, h.base+path))
	if !strings.HasPrefix(loc.String(), h.up.URL+"/") {
		t.Fatalf("出发端点跳到了 %s, 期望上游的授权页", loc)
	}
	if got, want := loc.Query().Get("redirect_uri"), h.base+testMount+"/federation/"+testUpstream+"/callback"; got != want {
		t.Fatalf("给上游的回调地址 %s, 期望 %s (由 PublicURL 与 Mount 推出)", got, want)
	}
	return loc
}

// callbackURL 上游批准 user 之后带着授权码回到的地址 (浏览器还没打开它)。
func (h *harness) callbackURL(t *testing.T, b *conformance.Browser, authorize *url.URL, user conformance.TestUser) *url.URL {
	t.Helper()
	h.up.Approve(authorize.Query().Get("state"), user)
	return conformance.MustLocation(t, b.Get(t, authorize.String()))
}

// signIn 走一遍: 出发 → 上游 → 回调。返回回调的响应。
func (h *harness) signIn(t *testing.T, b *conformance.Browser, user conformance.TestUser, next string) *http.Response {
	t.Helper()
	back := h.callbackURL(t, b, h.toUpstream(t, b, startPath(next)), user)
	return b.Get(t, back.String())
}

func (h *harness) lastSignIn(t *testing.T) federation.UpstreamSignIn {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.signIns) == 0 {
		t.Fatal("AfterSignIn 没被调过")
	}
	return h.signIns[len(h.signIns)-1]
}

func (h *harness) counts() (signIns, failures int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.signIns), len(h.failures)
}

func (h *harness) lastFailure(t *testing.T) federation.UpstreamFailure {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.failures) == 0 {
		t.Fatal("Failed 没被调过")
	}
	return h.failures[len(h.failures)-1]
}

func (h *harness) eventKinds() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, e := range h.events {
		k := string(e.Kind)
		if e.Reason != "" {
			k += "/" + e.Reason
		}
		out = append(out, k)
	}
	return out
}

// lockedBuffer 并发写日志用的缓冲。
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
