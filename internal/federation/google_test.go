package federation

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/login"
)

// TestStart_PromptReachesUpstream ⭐ 发给上游授权页的 prompt 总是 select_account,
// 不论停车的请求带不带 prompt=login。
//
// 不带 prompt 时, 浏览器里登着单个 Google 账号会被静默返回, 用户连选择器都看不到 ——
// 无会话设计的"随时能换上游账号"就落不了地。值没传到上游授权页地址里就等于没做,
// 所以从 start 一路测到授权页地址; 同一趟必须带上的 state、nonce、PKCE 一并核对。
func TestStart_PromptReachesUpstream(t *testing.T) {
	for _, next := range []string{fixtureNext, fixtureNext + "&prompt=login", fixtureNext + "&prompt=login+consent"} {
		f := newFedHandler(t, nil)
		if err := f.provider.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.start(t, next)
		q := f.authURL
		if q.Get("prompt") != "select_account" {
			t.Errorf("next=%q: prompt = %q, 期望 select_account", next, q.Get("prompt"))
		}
		if q.Has("max_age") {
			t.Errorf("next=%q: 不该带 max_age", next)
		}
		for _, name := range []string{"state", "nonce", "code_challenge"} {
			if q.Get(name) == "" {
				t.Errorf("授权页地址缺 %s", name)
			}
		}
		if q.Get("redirect_uri") != "https://akasha.example.test/federation/fake/callback" {
			t.Errorf("redirect_uri = %q", q.Get("redirect_uri"))
		}
	}
}

// TestCombinedBridge_PromptReachesUpstream 合成的 bridge: 两类停车事务 (授权请求、
// 「已授权的应用」页) 发给上游的都是 select_account。
func TestCombinedBridge_PromptReachesUpstream(t *testing.T) {
	up := newFakeUpstream(t)
	bridge := CombineBridges(login.PageURL,
		OPBridge{SafeNext: spySafeNext},
		OPBridge{SafeNext: func(n string) bool { return n == "/account/x" }},
	)
	p := newTestProvider(t, up, bridge.SafeNext, false)
	if err := p.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	newTestHandler(t, Deps{Registry: NewRegistry(p), OP: bridge}).Register(mux)
	for _, next := range []string{"/authorize?prompt=login", "/authorize?x=1", "/account/x"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/federation/fake/start?next="+url.QueryEscape(next), nil))
		loc, _ := url.Parse(w.Header().Get("Location"))
		if got := loc.Query().Get("prompt"); got != "select_account" {
			t.Errorf("next=%q: prompt = %q, 期望 select_account", next, got)
		}
	}
}

// TestStart_StateCookie akasha 的联邦状态 cookie: 名字、作用域与属性本身就是防护的一部分。
func TestStart_StateCookie(t *testing.T) {
	for _, secure := range []bool{true, false} {
		up := newFakeUpstream(t)
		p := newTestProvider(t, up, spySafeNext, secure)
		if err := p.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if _, err := p.Begin(w, fixtureNext); err != nil {
			t.Fatal(err)
		}
		c := w.Result().Cookies()[0]
		if !strings.HasPrefix(c.Name, "akasha_fed_") {
			t.Errorf("cookie 名 = %q, 期望 akasha_fed_ 开头", c.Name)
		}
		if c.Path != "/federation/" {
			t.Errorf("Path = %q, 应限定在 /federation/ 以免污染其他请求", c.Path)
		}
		if !c.HttpOnly {
			t.Error("缺 HttpOnly —— 页面脚本可读走联邦状态")
		}
		if c.SameSite != http.SameSiteLaxMode {
			// Strict 会掐掉从上游跳回时的 cookie, 联邦登录直接失效; None 则放宽到任意跨站请求
			t.Errorf("SameSite = %v, 必须是 Lax", c.SameSite)
		}
		if c.MaxAge <= 0 {
			t.Error("未设置 MaxAge —— 废弃的状态 cookie 会一直堆在浏览器里")
		}
		if c.Secure != secure {
			t.Errorf("cookieSecure=%v 时 cookie 的 Secure=%v", secure, c.Secure)
		}
	}
}

// TestNewGoogleProvider 构造不访问网络; 凭证或 cookie 密钥为空在构造时就失败;
// 回调地址由 issuer 生成。
func TestNewGoogleProvider(t *testing.T) {
	ok := GoogleSettings{
		ClientID: "id", ClientSecret: "secret", Issuer: "https://akasha.example.test",
		CookieSecret: testCookieSecret, FlowTTL: 10 * time.Minute, SafeNext: spySafeNext,
	}
	p, err := NewGoogleProvider(ok)
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if p.Name() != "google" {
		t.Errorf("Name = %q", p.Name())
	}
	if p.cfg.IssuerURL != GoogleIssuer {
		t.Errorf("上游 issuer = %q", p.cfg.IssuerURL)
	}
	if p.cfg.RedirectURL != "https://akasha.example.test/federation/google/callback" {
		t.Errorf("回调地址 = %q", p.cfg.RedirectURL)
	}
	// 还没取发现文档: 不可用, 但构造成功
	if !errors.Is(p.Ready(), ErrUpstreamUnavailable) {
		t.Errorf("没取发现文档时 Ready = %v", p.Ready())
	}
	if _, err := p.Begin(httptest.NewRecorder(), fixtureNext); !errors.Is(err, ErrUpstreamUnavailable) {
		t.Errorf("没取发现文档时 Begin = %v", err)
	}

	for name, change := range map[string]func(s *GoogleSettings){
		"client id 为空":     func(s *GoogleSettings) { s.ClientID = "" },
		"client secret 为空": func(s *GoogleSettings) { s.ClientSecret = "" },
		"cookie 密钥为空":      func(s *GoogleSettings) { s.CookieSecret = "" },
		"缺回跳判据":            func(s *GoogleSettings) { s.SafeNext = nil },
	} {
		s := ok
		change(&s)
		if _, err := NewGoogleProvider(s); err == nil {
			t.Errorf("%s: 应在构造时被拒", name)
		}
	}
}

// TestCallbackURL 回调地址与路由出自同一处: 生成的地址正好落在回调路由上。
func TestCallbackURL(t *testing.T) {
	got, err := CallbackURL("https://akasha.example.test", "google")
	if err != nil || got != "https://akasha.example.test/federation/google/callback" {
		t.Fatalf("CallbackURL = %q, %v", got, err)
	}
	u, _ := url.Parse(got)
	mux := http.NewServeMux()
	hit := ""
	mux.HandleFunc(routeCallback, func(_ http.ResponseWriter, r *http.Request) { hit = r.PathValue("provider") })
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, u.Path, nil))
	if hit != "google" {
		t.Errorf("生成的回调地址 %q 没有落在回调路由上", u.Path)
	}
}
