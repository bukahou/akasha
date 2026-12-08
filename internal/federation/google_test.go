package federation

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestGooglePrompt 发给 Google 的 prompt。
//
// 这个函数的行为直接决定用户【能不能换 Google 账号】——
// 返回空串或不带 prompt 时, 浏览器里登着单个 Google 账号会被静默返回,
// 用户连选择器都看不到。无会话定案宣称的"随时能换上游账号"就落不了地。
func TestGooglePrompt(t *testing.T) {
	if got := googlePrompt(false); got != "select_account" {
		t.Errorf("默认 prompt = %q, 期望 select_account —— 下游没要求时也要给选择器", got)
	}
	if got := googlePrompt(true); got != "login" {
		t.Errorf("要求重新验证时 prompt = %q, 期望 login (比选账号更强)", got)
	}
}

// TestStart_PromptReachesUpstream ⭐ 发给上游授权页的 prompt 取决于停车的请求要不要重新验证。
//
// 中间函数算得再对, 值没传到上游授权页地址里就等于没做 —— 所以从 start 一路测到
// 授权页地址。同一趟必须带上的 state、nonce、PKCE 一并核对。
func TestStart_PromptReachesUpstream(t *testing.T) {
	for _, c := range []struct {
		reauth bool
		want   string
	}{{false, "select_account"}, {true, "login"}} {
		f := newFedHandler(t, nil)
		if err := f.provider.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.spy.reauth = c.reauth
		f.start(t, fixtureNext)
		q := f.authURL
		if q.Get("prompt") != c.want {
			t.Errorf("reauthenticate=%v: prompt = %q, 期望 %q", c.reauth, q.Get("prompt"), c.want)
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

// TestCombinedBridge_ReauthenticateReachesUpstream 合成的 bridge: 停车的授权请求要求重新验证
// 时发 login; 「已授权的应用」页那一类没有 Reauthenticate, 发默认的 select_account。
func TestCombinedBridge_ReauthenticateReachesUpstream(t *testing.T) {
	up := newFakeUpstream(t)
	bridge := CombineBridges(
		OPBridge{SafeNext: spySafeNext, Reauthenticate: func(next string) bool { return strings.Contains(next, "prompt=login") }},
		OPBridge{SafeNext: func(n string) bool { return n == "/account/x" }},
	)
	p := newTestProvider(t, up, bridge.SafeNext, false)
	if err := p.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHandler(NewRegistry(p), nil, bridge).Register(mux)
	for next, want := range map[string]string{
		"/authorize?prompt=login": "login",
		"/authorize?x=1":          "select_account",
		"/account/x":              "select_account",
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/federation/fake/start?next="+url.QueryEscape(next), nil))
		loc, _ := url.Parse(w.Header().Get("Location"))
		if got := loc.Query().Get("prompt"); got != want {
			t.Errorf("next=%q: prompt = %q, 期望 %q", next, got, want)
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
		if _, err := p.Begin(w, fixtureNext, false); err != nil {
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
	if _, err := p.Begin(httptest.NewRecorder(), fixtureNext, false); !errors.Is(err, ErrUpstreamUnavailable) {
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
