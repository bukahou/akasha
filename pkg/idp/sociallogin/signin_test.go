package sociallogin

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// ⭐ 按钮地址 → 上游 → 回调 → AfterSignIn: 第一次用这个上游身份登录自动建号 (Created)、第二次不建、是同一个账号;
// At 是这次回调的时刻; 应用拿到的是上游给的资料; 事件里有两次登录; 日志里没有用户编号与内部稳定键。
func TestSignIn_第一次建号第二次不建(t *testing.T) {
	h := newHarness(t)
	user := newUser("first-")
	start := h.social.StartURL(testUpstream, "/home?tab=1")
	if want := testMount + "/federation/" + testUpstream + "/start?next=" + url.QueryEscape("/home?tab=1"); start != want {
		t.Fatalf("按钮地址 %s, 期望 %s", start, want)
	}

	var got []federation.UpstreamSignIn
	for range 2 {
		b := conformance.NewBrowser(t, nil)
		before := time.Now()
		back := h.callbackURL(t, b, h.toUpstream(t, b, start), user)
		resp := b.Get(t, back.String())
		if loc := conformance.MustLocation(t, resp); loc.Path != "/app/signed-in" || loc.Query().Get("next") != "/home?tab=1" {
			t.Fatalf("回调之后去了 %s, 期望应用的 AfterSignIn 送去的地方", loc)
		}
		s := h.lastSignIn(t)
		if s.At.Before(before) || s.At.After(time.Now()) {
			t.Errorf("At %v 不在这次回调的时间窗之内", s.At)
		}
		got = append(got, s)
	}
	if !got[0].Created || got[1].Created {
		t.Errorf("Created: 第一次 %v、第二次 %v; 期望 true、false", got[0].Created, got[1].Created)
	}
	if got[0].User.ID == "" || got[1].User.ID != got[0].User.ID {
		t.Fatalf("两次登录的账号 %q、%q, 期望同一个", got[0].User.ID, got[1].User.ID)
	}
	if n := h.accounts.creates.Load(); n != 1 {
		t.Errorf("建号 %d 次, 期望 1 次", n)
	}
	s := got[1]
	if s.Upstream != testUpstream || s.Identity.Provider != h.up.URL || s.Identity.Subject != user.Key ||
		s.User.Email != user.Email || !s.User.EmailVerified || s.User.Name != user.Name || s.User.AvatarURL != user.Picture || !s.User.Enabled {
		t.Errorf("应用拿到的登录结果 %+v / %+v", s, *s.User)
	}
	if fi, err := h.accounts.GetIdentity(t.Context(), h.up.URL, user.Key); err != nil || fi == nil || fi.UserID != s.User.ID {
		t.Errorf("上游身份关联: (%v, %v)", fi, err)
	}
	if kinds := h.eventKinds(); !slices.Equal(kinds, []string{string(audit.UpstreamSignedIn), string(audit.UpstreamSignedIn)}) {
		t.Errorf("事件 %v", kinds)
	}
	h.mu.Lock()
	created := []bool{h.events[0].Created, h.events[1].Created}
	h.mu.Unlock()
	if !slices.Equal(created, []bool{true, false}) {
		t.Errorf("事件的 Created %v", created)
	}
	logs := h.logs.String()
	if internal := account.DeriveInternalID(h.up.URL, user.Key); strings.Contains(logs, internal) || strings.Contains(logs, string(s.User.ID)) {
		t.Error("日志里有内部稳定键或用户编号")
	}
}

// 准入不放行 → Failed 收到 not_admitted, 什么都不建 (没有用户、没有上游身份关联); 已有账号的照常登录。
func TestSignIn_准入不放行什么都不建(t *testing.T) {
	h := newHarness(t)
	user := newUser(notAdmittedPrefix)
	resp := h.signIn(t, conformance.NewBrowser(t, nil), user, "/home")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("准入不放行: %d, 期望应用的 Failed 写的 403", resp.StatusCode)
	}
	f := h.lastFailure(t)
	if f.Reason != federation.ReasonNotAdmitted || f.Provider != testUpstream || f.Next != "/home" || f.Handle != "" || f.Intent != "" {
		t.Errorf("Failed 收到 %+v", f)
	}
	if signIns, _ := h.counts(); signIns != 0 {
		t.Error("准入不放行却调了 AfterSignIn")
	}
	if n := h.accounts.creates.Load(); n != 0 {
		t.Errorf("准入不放行却建了 %d 次号", n)
	}
	if fi, err := h.accounts.GetIdentity(t.Context(), h.up.URL, user.Key); err != nil || fi != nil {
		t.Errorf("准入不放行却留下了上游身份关联: (%v, %v)", fi, err)
	}
	if kinds := h.eventKinds(); !slices.Equal(kinds, []string{string(audit.UpstreamFailed) + "/" + federation.ReasonNotAdmitted}) {
		t.Errorf("事件 %v", kinds)
	}
}

// 应用停用了的账号进不来: Failed 收到 banned, 不调 AfterSignIn。
func TestSignIn_停用的账号进不来(t *testing.T) {
	h := newHarness(t)
	user := newUser("banned-")
	h.signIn(t, conformance.NewBrowser(t, nil), user, "")
	id := h.lastSignIn(t).User.ID
	if err := h.accounts.SetEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	resp := h.signIn(t, conformance.NewBrowser(t, nil), user, "/home")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("停用的账号: %d", resp.StatusCode)
	}
	if f := h.lastFailure(t); f.Reason != federation.ReasonBanned || f.Next != "/home" {
		t.Errorf("Failed 收到 %+v", f)
	}
	if signIns, _ := h.counts(); signIns != 1 {
		t.Errorf("停用的账号却调了 AfterSignIn (共 %d 次)", signIns)
	}
}

// state 被改了、往返 cookie 丢了 (登录 CSRF: 回调地址被送进另一个浏览器): Failed 收到 state, 不建号、不登录。
func TestSignIn_state被改或cookie丢了(t *testing.T) {
	h := newHarness(t)
	cases := map[string]func(t *testing.T, b *conformance.Browser, back *url.URL) *http.Response{
		"state 被改": func(t *testing.T, b *conformance.Browser, back *url.URL) *http.Response {
			q := back.Query()
			state := q.Get("state")
			// 只改最后一位: cookie 名按 state 的前几位取, 改后面的才是「cookie 在、state 对不上」
			last := "A"
			if strings.HasSuffix(state, "A") {
				last = "B"
			}
			q.Set("state", state[:len(state)-1]+last)
			back.RawQuery = q.Encode()
			return b.Get(t, back.String())
		},
		"cookie 丢了": func(t *testing.T, _ *conformance.Browser, back *url.URL) *http.Response {
			return conformance.NewBrowser(t, nil).Get(t, back.String())
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			user := newUser("csrf-")
			b := conformance.NewBrowser(t, nil)
			back := h.callbackURL(t, b, h.toUpstream(t, b, startPath("/home")), user)
			signIns, failures := h.counts()
			if resp := tamper(t, b, back); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("回调: %d, 期望应用的 Failed 写的 403", resp.StatusCode)
			}
			if after, _ := h.counts(); after != signIns {
				t.Fatal("回调没核过却调了 AfterSignIn")
			}
			if _, after := h.counts(); after != failures+1 {
				t.Fatal("没调 Failed")
			}
			if f := h.lastFailure(t); f.Reason != federation.ReasonState || f.Next != "" {
				t.Errorf("Failed 收到 %+v, 期望 state 且没有 next (上下文丢了)", f)
			}
			if fi, err := h.accounts.GetIdentity(t.Context(), h.up.URL, user.Key); err != nil || fi != nil {
				t.Errorf("回调没核过却建了号: (%v, %v)", fi, err)
			}
		})
	}
}

// next 指向外站 (或不是本站路径) 的被丢掉: 出发端点不放进往返状态, 成功之后 Next 为空串; 按钮地址里也不带。
// 本站路径原样带回。应用给了自己的 SafeNext 时照它。
func TestSignIn_next指向外站被丢掉(t *testing.T) {
	h := newHarness(t)
	user := newUser("next-")
	for _, next := range []string{"https://evil.example.com/phish", "//evil.example.com/x", "/\\evil.example.com", "javascript:alert(1)"} {
		h.signIn(t, conformance.NewBrowser(t, nil), user, next)
		if got := h.lastSignIn(t).Next; got != "" {
			t.Errorf("next %q 被带回成 %q, 期望丢掉", next, got)
		}
		if start := h.social.StartURL(testUpstream, next); strings.Contains(start, "evil") || strings.Contains(start, "javascript") {
			t.Errorf("按钮地址带着外站的 next: %s", start)
		}
	}
	h.signIn(t, conformance.NewBrowser(t, nil), user, "/settings?x=1")
	if got := h.lastSignIn(t).Next; got != "/settings?x=1" {
		t.Errorf("本站路径被带回成 %q", got)
	}

	only := newHarness(t, func(_ *harness, c *Config) {
		c.SafeNext = func(next string) bool { return strings.HasPrefix(next, "/app/") }
	})
	only.signIn(t, conformance.NewBrowser(t, nil), user, "/other")
	if got := only.lastSignIn(t).Next; got != "" {
		t.Errorf("应用的 SafeNext 不认的 next 被带回成 %q", got)
	}
	only.signIn(t, conformance.NewBrowser(t, nil), user, "/app/home")
	if got := only.lastSignIn(t).Next; got != "/app/home" {
		t.Errorf("应用的 SafeNext 认的 next 被带回成 %q", got)
	}
}

// 不认识的上游名: 出发与回调都是 404 (没给 Pages 时纯文本; 给了用它的页面), 不调应用的两个钩子。
func TestSignIn_不认识的上游404(t *testing.T) {
	pages := &recordingPages{}
	for name, h := range map[string]*harness{
		"纯文本":   newHarness(t),
		"应用的页面": newHarness(t, func(_ *harness, c *Config) { c.Pages = pages }),
	} {
		t.Run(name, func(t *testing.T) {
			b := conformance.NewBrowser(t, nil)
			for _, path := range []string{"/start?next=%2Fhome", "/callback?code=x&state=y"} {
				resp := b.Get(t, h.base+testMount+"/federation/nope"+path)
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("%s: %d, 期望 404", path, resp.StatusCode)
				}
			}
			if signIns, failures := h.counts(); signIns != 0 || failures != 0 {
				t.Errorf("不认识的上游调了应用的钩子: %d, %d", signIns, failures)
			}
			// 挂在 Mount 下: 根下的同一条路径不存在
			if resp := b.Get(t, h.base+"/federation/"+testUpstream+"/start"); resp.StatusCode != http.StatusNotFound {
				t.Errorf("根下的出发端点: %d, 期望 404 (端点在 %s 下)", resp.StatusCode, testMount)
			}
		})
	}
	if pages.unknown.Load() != 2 {
		t.Errorf("应用的 404 页被用了 %d 次, 期望 2 次", pages.unknown.Load())
	}
}

// 上游还没取到发现文档: 出发 → Failed 收到 unavailable (next 留着, 稍后可直接重试); 就绪检查项报未就绪。
func TestSignIn_上游暂不可用(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	social, err := NewSocialLogin(Config{
		PublicURL: "https://app.example.test", Secret: testSecret, Accounts: account.NewMemoryStore(), Logger: slog.New(slog.DiscardHandler),
		Upstreams:   []federation.OIDCUpstream{{Name: testUpstream, IssuerURL: down.URL, ClientID: "c", ClientSecret: "s"}},
		AfterSignIn: func(http.ResponseWriter, *http.Request, federation.UpstreamSignIn) { t.Error("不该登录成功") },
		Failed: func(w http.ResponseWriter, _ *http.Request, f federation.UpstreamFailure) {
			if f.Reason != federation.ReasonUnavailable || f.Next != "/home" {
				t.Errorf("Failed 收到 %+v", f)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := social.DiscoverUpstream(t.Context(), testUpstream); err == nil {
		t.Fatal("发现文档回 503, DiscoverUpstream 应失败")
	}
	mux := http.NewServeMux()
	social.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, social.StartURL(testUpstream, "/home"), nil))
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
		t.Errorf("上游暂不可用时出发: %d, cookie %v", w.Code, w.Result().Cookies())
	}
	checks := social.Readiness()
	if len(checks) != 1 || checks[0].Name != "upstream-"+testUpstream || !checks[0].Optional {
		t.Fatalf("就绪检查项 %+v", checks)
	}
	if err := checks[0].Probe(t.Context()); !errors.Is(err, ErrUpstreamUnavailable) {
		t.Errorf("没取到发现文档的上游: %v, 期望 ErrUpstreamUnavailable", err)
	}
}

// 往返 cookie: 前缀 akasha_fed_、Path 是 <Mount>/federation/、HttpOnly; PublicURL 是 https 时只走 https, http 时不设 Secure。
func TestSignIn_往返cookie(t *testing.T) {
	for publicURL, secure := range map[string]bool{"https://app.example.test": true, "http://127.0.0.1:8080": false} {
		h := newHarness(t, func(_ *harness, c *Config) { c.PublicURL = publicURL })
		mux := http.NewServeMux()
		h.social.Register(mux)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, h.social.StartURL(testUpstream, "/home"), nil))
		if w.Code != http.StatusFound {
			t.Fatalf("%s: 出发 %d", publicURL, w.Code)
		}
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil || loc.Query().Get("redirect_uri") != publicURL+testMount+"/federation/"+testUpstream+"/callback" {
			t.Errorf("%s: 给上游的回调地址 %v", publicURL, loc)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("%s: 种了 %d 个 cookie", publicURL, len(cookies))
		}
		c := cookies[0]
		if !strings.HasPrefix(c.Name, federation.DefaultCookiePrefix) || c.Path != testMount+"/federation/" || !c.HttpOnly || c.Secure != secure {
			t.Errorf("%s: cookie 名 %q、Path %q、HttpOnly %v、Secure %v (期望 %v)", publicURL, c.Name, c.Path, c.HttpOnly, c.Secure, secure)
		}
	}
}

// recordingPages 应用给的 404 / 500 页面。
type recordingPages struct{ unknown, serverError atomic.Int32 }

func (p *recordingPages) UnknownProvider(w http.ResponseWriter, _ *http.Request) {
	p.unknown.Add(1)
	http.Error(w, "app: unknown sign-in method", http.StatusNotFound)
}

func (p *recordingPages) ServerError(w http.ResponseWriter, _ *http.Request, _ string) {
	p.serverError.Add(1)
	http.Error(w, "app: server error", http.StatusInternalServerError)
}

// 别的网站让访客打开的「取消」回调: 没有对应的往返状态, 不算用户取消 (不发 cancelled 的事件)。真的在上游取消的照旧。
func TestSignIn_没有状态的取消回调不算取消(t *testing.T) {
	h := newHarness(t)
	b := conformance.NewBrowser(t, nil)
	callback := h.base + testMount + "/federation/" + testUpstream + "/callback?error=access_denied"
	b.Get(t, callback+"&state="+strings.Repeat("0", 64))
	if got := h.lastFailure(t).Reason; got != federation.ReasonState {
		t.Errorf("编造的取消回调: %s, 期望 state", got)
	}
	state := h.toUpstream(t, b, startPath("/app")).Query().Get("state")
	b.Get(t, callback+"&state="+state)
	if f := h.lastFailure(t); f.Reason != federation.ReasonCancelled || f.Next != "/app" {
		t.Errorf("真的取消: %+v, 期望 cancelled、next = /app", f)
	}
	if got, want := h.eventKinds(), []string{"upstream.failed/state", "upstream.failed/cancelled"}; !slices.Equal(got, want) {
		t.Errorf("事件 %v, 期望 %v", got, want)
	}
}
