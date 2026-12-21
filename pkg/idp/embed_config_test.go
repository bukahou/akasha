package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// TestNewEngine_内置形的配置 路径前缀的形状、前缀只能配内置形、内置形才有的字段、有上游时必填
// AfterUpstream、issuer 不带路径、上游的回调地址不在 issuer 的主机上: 都在装配时失败。
func TestNewEngine_内置形的配置(t *testing.T) {
	embedded := SignIn{ResumeURL: func(next string) string { return "/continue?next=" + next }}
	after := func(http.ResponseWriter, *http.Request, *account.User, string) {}
	cases := map[string]struct {
		mutate func(*Config)
		want   error
	}{
		"前缀不以 / 开头":  {func(c *Config) { c.Mount, c.SignIn = "oauth", embedded }, errBadMount},
		"前缀以 / 结尾":   {func(c *Config) { c.Mount, c.SignIn = "/oauth/", embedded }, errBadMount},
		"前缀含 //":     {func(c *Config) { c.Mount, c.SignIn = "/a//b", embedded }, errBadMount},
		"前缀在发现文档下":   {func(c *Config) { c.Mount, c.SignIn = "/.well-known/x", embedded }, errBadMount},
		"前缀带查询串":     {func(c *Config) { c.Mount, c.SignIn = "/oauth?x", embedded }, errBadMount},
		"托管形配前缀":     {func(c *Config) { c.Mount = "/oauth" }, errMountNeedsSignIn},
		"托管形配了内置的字段": {func(c *Config) { c.SignIn.AfterUpstream = after }, errSignInHostedOnly},
		"有效期为负": {func(c *Config) {
			c.SignIn = embedded
			c.SignIn.RequestTTL = -time.Second
		}, errNegativeRequestTTL},
		"内置形有上游却没有 AfterUpstream": {func(c *Config) {
			c.SignIn = embedded
			c.Upstreams = []federation.OIDCUpstream{testUpstream("up")}
		}, errNoAfterUpstream},
		"issuer 带路径": {func(c *Config) { c.Issuer = "https://idp.example.test/base" }, errIssuerHasPath},
		"两种上游登录之后的去处都给了": {func(c *Config) {
			c.SignIn = embedded
			c.Upstreams = []federation.OIDCUpstream{testUpstream("up")}
			c.SignIn.AfterUpstream = after
			c.SignIn.AfterUpstreamSignIn = func(http.ResponseWriter, *http.Request, federation.UpstreamSignIn) {}
		}, errNoAfterUpstream},
		"托管形配了绑定的字段": {func(c *Config) {
			c.SignIn.SessionUser = func(*http.Request) (account.UserID, bool) { return "", false }
		}, errSignInHostedOnly},
		"托管形配了上游身份关联": {func(c *Config) { c.Identities = account.NewMemoryStore() }, errAccountsHostedOnly},
		"托管形配了注销":     {func(c *Config) { c.Deletion.Eraser = account.NewMemoryStore() }, errAccountsHostedOnly},
		"托管形配了本地账号的钩子": {func(c *Config) {
			c.AccountPolicy.Local.SignInMethods = func(context.Context, account.UserID) (int, error) { return 1, nil }
		}, errAccountsHostedOnly},
		"托管形配了本地账号的近期认证窗口": {func(c *Config) { c.AccountPolicy.Local.ReauthWindow = time.Minute }, errAccountsHostedOnly},
		"近期认证窗口两处不一致": {func(c *Config) {
			c.SignIn = embedded
			c.SignIn.ReauthWindow = 5 * time.Minute
			c.AccountPolicy.Local.ReauthWindow = 10 * time.Minute
		}, errReauthWindows},
		"绑定没有 SessionUser": {func(c *Config) {
			c.SignIn = embedded
			c.Identities = account.NewMemoryStore()
			c.SignIn.UpstreamFailed = func(http.ResponseWriter, *http.Request, federation.UpstreamFailure) {}
			c.SignIn.AfterLink = func(http.ResponseWriter, *http.Request, LinkResult) {}
		}, errIntentHooks},
		"再认证没有 UpstreamFailed": {func(c *Config) {
			c.SignIn = embedded
			c.SignIn.SessionUser = func(*http.Request) (account.UserID, bool) { return "", false }
			c.SignIn.AfterReauth = func(http.ResponseWriter, *http.Request, ReauthResult) {}
		}, errIntentHooks},
		"绑定没有 Identities": {func(c *Config) {
			c.SignIn = embedded
			c.SignIn.SessionUser = func(*http.Request) (account.UserID, bool) { return "", false }
			c.SignIn.UpstreamFailed = func(http.ResponseWriter, *http.Request, federation.UpstreamFailure) {}
			c.SignIn.AfterLink = func(http.ResponseWriter, *http.Request, LinkResult) {}
		}, errLinkIdentities},
		"近期认证的窗口为负": {func(c *Config) {
			c.SignIn = embedded
			c.SignIn.ReauthWindow = -time.Second
		}, errNegativeWindow},
		"注销缺墓碑": {func(c *Config) {
			c.SignIn = embedded
			c.Deletion.Eraser = account.NewMemoryStore()
		}, errDeletionParts},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := minimalConfig(t)
			tc.mutate(&cfg)
			_, err := NewEngine(cfg)
			var se *SetupError
			if !errors.As(err, &se) || se.Step != stepConfig || !errors.Is(err, tc.want) {
				t.Errorf("得到 %v, 期望配置那一步的 %v", err, tc.want)
			}
		})
	}

	// 上游的说明不合法 (状态 cookie 的 Path 盖不住回调路径): 构造上游那一步失败, 指明是哪个上游
	cfg := minimalConfig(t)
	bad := testUpstream("up")
	bad.CookiePath = "/elsewhere/"
	cfg.Upstreams = []federation.OIDCUpstream{bad}
	_, err := NewEngine(cfg)
	var se *SetupError
	if !errors.As(err, &se) || se.Step != stepUpstream || se.Upstream != "up" {
		t.Errorf("CookiePath 不对: %v, 期望构造上游 up 那一步失败", err)
	}

	// 对照: 内置形的最小配置 (挂在前缀下、有上游) 能装配
	ok := minimalConfig(t)
	ok.Mount, ok.SignIn = "/oauth", embedded
	ok.SignIn.AfterUpstream = after
	ok.Upstreams = []federation.OIDCUpstream{testUpstream("up")}
	if _, err := NewEngine(ok); err != nil {
		t.Fatalf("对照: 内置形装配失败: %v", err)
	}
}

// TestHandleSealer 句柄过期即无效 (时刻在签名里); 两种用途的密钥互相独立; 签发时刻在将来太多的不认。
func TestHandleSealer(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newHandleSealer("0123456789abcdef0123456789abcdef", 0)
	s.now = func() time.Time { return now }
	h := s.sealParked("/authorize?client_id=x")
	if next, err := s.openParked(h); err != nil || next != "/authorize?client_id=x" {
		t.Fatalf("对照: %q %v", next, err)
	}
	s.now = func() time.Time { return now.Add(DefaultRequestTTL) }
	if _, err := s.openParked(h); !errors.Is(err, ErrInvalidHandle) {
		t.Errorf("过了有效期: %v", err)
	}
	s.now = func() time.Time { return now.Add(-2 * time.Minute) }
	if _, err := s.openParked(h); !errors.Is(err, ErrInvalidHandle) {
		t.Errorf("签发时刻在将来: %v", err)
	}
	s.now = func() time.Time { return now }
	ticket := s.sealConsent("/authorize?client_id=x", "u-1", "openid", time.Now())
	if _, _, _, err := s.openConsent(ticket, "u-1"); err != nil {
		t.Fatalf("对照: %v", err)
	}
	s.now = func() time.Time { return now.Add(consentTicketTTL) }
	if _, _, _, err := s.openConsent(ticket, "u-1"); !errors.Is(err, ErrInvalidHandle) {
		t.Errorf("同意凭证过了有效期: %v", err)
	}
	other := newHandleSealer("another-secret-another-secret-xx", 0)
	other.now = func() time.Time { return now }
	if _, err := other.openParked(h); !errors.Is(err, ErrInvalidHandle) {
		t.Errorf("别的密钥签的句柄被认了: %v", err)
	}
}

// TestHandleIn 上游登录失败时库在 next 的查询参数里认出停车请求的句柄: 只认签名对得上的。
func TestHandleIn(t *testing.T) {
	e := &Engine{handles: newHandleSealer("0123456789abcdef0123456789abcdef", 0)}
	handle := e.handles.sealParked("/oauth/authorize?client_id=c")
	forged := newHandleSealer("another-secret-another-secret-xx", 0).sealParked("/oauth/authorize?client_id=c")
	for name, c := range map[string]struct{ next, want string }{
		"续跑页带着句柄":      {"/app/continue?next=" + url.QueryEscape(handle), handle},
		"别的参数在前":       {"/app/continue?lang=en&h=" + url.QueryEscape(handle), handle},
		"别的密钥签的":       {"/app/continue?next=" + url.QueryEscape(forged), ""},
		"随便一个串":        {"/app/continue?next=not-a-handle", ""},
		"没有查询参数":       {"/app/apps", ""},
		"空串":           {"", ""},
		"句柄放在路径里 (不认)": {"/app/continue/" + handle, ""},
	} {
		if got := e.handleIn(c.next); got != c.want {
			t.Errorf("%s: 认出 %q, 期望 %q", name, got, c.want)
		}
	}
}

// TestParkedCookies 句柄换成记号另放 cookie, 回调时换回; 取不到 cookie、cookie 被换掉时原样 (应用续跑得到 ErrInvalidHandle)。
func TestParkedCookies(t *testing.T) {
	sealer := newHandleSealer("0123456789abcdef0123456789abcdef", 0)
	p := newParkedCookies(sealer, []federation.OIDCUpstream{{Name: "up", CookiePrefix: "app_"}}, "/oauth", true)
	handle := sealer.sealParked("/oauth/authorize?client_id=c")
	next := "/app/continue?lang=en&next=" + handle
	w := httptest.NewRecorder()
	packed := p.pack(w, "up", next)
	if strings.Contains(packed, handle) || len(packed) > len("/app/continue?lang=en&next=")+1+parkedDigestLen {
		t.Fatalf("换短之后 %q", packed)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != handle || cookies[0].Path != "/oauth/federation/" || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("放句柄的 cookie: %+v", cookies)
	}
	back := func(c *http.Cookie) string {
		r := httptest.NewRequest(http.MethodGet, "/oauth/federation/up/callback", nil)
		if c != nil {
			r.AddCookie(c)
		}
		return p.unpack(httptest.NewRecorder(), r, "up", packed)
	}
	if got := back(cookies[0]); got != next {
		t.Errorf("换回 %q, 期望 %q", got, next)
	}
	if got := back(nil); got != packed {
		t.Errorf("没有 cookie 时换回了 %q", got)
	}
	other := sealer.sealParked("/oauth/authorize?client_id=other")
	if got := back(&http.Cookie{Name: cookies[0].Name, Value: other}); got != packed {
		t.Errorf("cookie 被换成别的句柄时换回了 %q", got)
	}
	if got := p.pack(httptest.NewRecorder(), "up", "/app/apps"); got != "/app/apps" {
		t.Errorf("没有句柄的 next 被改成 %q", got)
	}
	if got := p.pack(httptest.NewRecorder(), "unknown", next); got != next {
		t.Errorf("不认识的上游也换了: %q", got)
	}
}

// TestHTTPTarget 交给应用的跳转地址只能是 http(s) 的绝对地址。
func TestHTTPTarget(t *testing.T) {
	for target, ok := range map[string]bool{
		"https://app.example.test/cb?code=x": true,
		"http://127.0.0.1:53682/callback":    true,
		"javascript:alert(1)//?code=x":       false,
		"data:text/html,x":                   false,
		"JavaScript:alert(1)":                false,
		"/relative?code=x":                   false,
		"//evil.example.test/cb":             false,
		"com.example.app:/oauth?code=x":      false,
	} {
		got, err := httpTarget(target, nil)
		if (err == nil) != ok || (ok && got != target) {
			t.Errorf("%q: (%q, %v), 期望放行 = %v", target, got, err, ok)
		}
	}
	if got, err := httpTarget("", nil); got != "" || err != nil {
		t.Errorf("空地址: (%q, %v)", got, err)
	}
}
