package consent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/login"
	"github.com/bukahou/akasha/pkg/idp/securityheaders"
)

const testSalt = "consent-test-salt-not-a-secret-000000000000"

// fakeOP 协议核心的替身: Describe 给固定内容, Approve / Deny 记下被调用。
type fakeOP struct {
	prompt     Prompt
	err        error
	approved   []string
	signedInAt []time.Time
	denied     []string
	// users Describe 与 Approve 拿到的用户编号, 按调用先后
	users []account.UserID
}

func (f *fakeOP) bridge() OPBridge {
	return OPBridge{
		Describe: func(_ context.Context, next string, userID account.UserID) (*Prompt, error) {
			f.users = append(f.users, userID)
			if f.err != nil {
				return nil, f.err
			}
			p := f.prompt
			return &p, nil
		},
		Approve: func(w http.ResponseWriter, r *http.Request, next string, userID account.UserID, signedInAt time.Time) {
			f.users = append(f.users, userID)
			f.signedInAt = append(f.signedInAt, signedInAt)
			f.approved = append(f.approved, next)
			http.Redirect(w, r, "https://tp.example.test/cb?code=x", http.StatusFound)
		},
		Deny: func(w http.ResponseWriter, r *http.Request, next, errCode, desc string) {
			f.denied = append(f.denied, errCode)
			http.Redirect(w, r, "https://tp.example.test/cb?error="+errCode, http.StatusFound)
		},
	}
}

type fakeLookup struct{}

func (fakeLookup) ClientName(_ context.Context, id string) string {
	if id == "tp" {
		return "Third Party"
	}
	return ""
}
func (fakeLookup) ResourceName(uri string) string {
	if uri == "https://api.example.test/mcp" {
		return "Example API"
	}
	return ""
}
func (fakeLookup) AccountLabel(context.Context, account.UserID) string {
	return "Some One (someone@example.test)"
}

type fakeGrants struct {
	calls []string
	users []account.UserID
	err   error
}

func (g *fakeGrants) ExpireGrant(_ context.Context, userID account.UserID, clientID, resource string, _ time.Time) (int64, error) {
	g.calls = append(g.calls, clientID+"|"+resource)
	g.users = append(g.users, userID)
	return 1, g.err
}

type fixture struct {
	h      *Handler
	gate   *Gate
	store  *faultyStore
	op     *fakeOP
	grants *fakeGrants
	mux    *http.ServeMux
	bundle *i18n.Bundle
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	store := &faultyStore{MemoryStore: NewMemoryStore()}
	gate, err := NewGate(store, testSalt, true)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{gate: gate, store: store, grants: &fakeGrants{}, bundle: bundle, op: &fakeOP{prompt: Prompt{
		ClientID: "tp", ClientName: "Third Party", Resource: "https://api.example.test/mcp", ResourceName: "Example API",
		Scope: "api.read", Scopes: []ScopeInfo{{Name: "api.read", Description: map[string]string{"en": "Read your data", "ja": "データを読む"}}},
		RedirectURI: "https://tp.example.test/cb", AccountLabel: "Some One (someone@example.test)", Subject: "sub-value",
	}}}
	f.h, err = NewHandler(Deps{
		Gate: gate, Bundle: bundle, OP: f.op.bridge(), Lookup: fakeLookup{}, Grants: f.grants,
		PairwiseSalt: testSalt, CookieSecure: true,
		Login: LoginLinks{
			Resume:        func(next string) string { return login.PageURL(next, "") },
			InternalError: login.PageURL("", login.ReasonInternal),
			Banned:        login.PageURL("", login.ReasonBanned),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.mux = http.NewServeMux()
	f.h.Register(f.mux)
	return f
}

// testSignedInAt 用户登录完成的时刻 (到同意页之前)。
var testSignedInAt = time.Unix(1_800_000_000, 0)

const testNext = "/authorize?client_id=tp&resource=https%3A%2F%2Fapi.example.test%2Fmcp"

// ask 协议核心把人送去同意页, 返回同意编号与 cookie。
func (f *fixture) ask(t *testing.T, userID account.UserID) (string, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	if err := f.gate.Ask(w, httptest.NewRequest(http.MethodGet, "/federation/x/callback", nil), testNext, userID, testSignedInAt); err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Path != "/consent" {
		t.Fatalf("Ask 没有送去同意页: %d %s", w.Code, loc)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Ask 写了 %d 个 cookie", len(cookies))
	}
	return loc.Query().Get("ticket"), cookies[0]
}

func (f *fixture) do(r *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func (f *fixture) show(id string, lang string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/consent?ticket="+id, nil)
	if lang != "" {
		r.Header.Set("Accept-Language", lang)
	}
	return f.do(r, cookies...)
}

func (f *fixture) submit(form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return f.do(r, cookies...)
}

var csrfField = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

func csrfOf(t *testing.T, body string) string {
	t.Helper()
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("页面里没有防跨站令牌: %s", body)
	}
	return m[1]
}

// TestAsk_凭证cookie 停车的请求与用户编号加密进 cookie: 只在同意页路径生效、5 分钟、
// HttpOnly / Secure / Lax; 内容读不出来。
func TestAsk_凭证cookie(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "4242")
	if !validTicketID(id) || c.Name != consentCookiePrefix+id {
		t.Errorf("同意编号 %q 与 cookie 名 %q 对不上", id, c.Name)
	}
	if c.Path != "/consent" || c.MaxAge != 300 || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie 属性不对: %+v", c)
	}
	for _, plain := range []string{"4242", "authorize", "client_id", "api.example.test"} {
		if strings.Contains(c.Value, plain) {
			t.Errorf("cookie 里能直接读到 %q —— 内部用户编号必须加密", plain)
		}
	}
	if strings.Count(c.Value, ".") != 4 {
		t.Errorf("cookie 不是 JWE 紧凑形式: %s", c.Value)
	}
}

// TestConsent_显示与允许 ⭐ 正常路径: 显示 → 允许 → 记一行同意 → 交回协议核心签码。
func TestConsent_显示与允许(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	w := f.show(id, "en", c)
	if w.Code != http.StatusOK {
		t.Fatalf("同意页返回 %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{"Third Party", "Example API", "Read your data", "api.read", "tp.example.test",
		"Some One (someone@example.test)", "/account/authorized-apps"} {
		if !strings.Contains(body, want) {
			t.Errorf("同意页缺 %q", want)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); csp != securityheaders.ConsentContentSecurityPolicy() {
		t.Errorf("同意页的 CSP 不对 (带着 form-action 的话, 提交之后的跳转会被浏览器拦下): %s", csp)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("同意页可以被缓存")
	}

	resp := f.submit(url.Values{"ticket": {id}, "csrf": {csrfOf(t, body)}, "decision": {"allow"}}, c)
	if resp.Code != http.StatusFound || !strings.Contains(resp.Header().Get("Location"), "code=") {
		t.Fatalf("允许之后: %d %s", resp.Code, resp.Header().Get("Location"))
	}
	if len(f.op.approved) != 1 || f.op.approved[0] != testNext {
		t.Errorf("交回协议核心的停车请求 = %v", f.op.approved)
	}
	recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp")
	if len(recs) != 1 || recs[0].Scope != "api.read" || recs[0].CreatedAt.IsZero() {
		t.Errorf("同意记录 = %+v", recs)
	}
	if ok, _ := f.gate.Granted(t.Context(), "42", "tp", "https://api.example.test/mcp", "api.read"); !ok {
		t.Error("允许之后 Granted 仍是 false")
	}
	// 凭证只用一次: 响应里清掉了 cookie; 拿着旧 cookie 再交一次也不行 (见下一条)
	if cleared := resp.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge >= 0 || cleared[0].Path != "/consent" {
		t.Errorf("提交后没有清掉凭证 cookie: %+v", cleared)
	}
}

// TestConsent_拒绝 拒绝 → access_denied 回投, 不记同意。
func TestConsent_拒绝(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	csrf := csrfOf(t, f.show(id, "", c).Body.String())
	resp := f.submit(url.Values{"ticket": {id}, "csrf": {csrf}, "decision": {"deny"}}, c)
	if resp.Code != http.StatusFound || len(f.op.denied) != 1 || f.op.denied[0] != "access_denied" {
		t.Errorf("拒绝之后: %d, 回投 %v", resp.Code, f.op.denied)
	}
	if len(f.op.approved) != 0 || len(f.store.recs) != 0 {
		t.Error("拒绝了却签码或记了同意")
	}
}

// TestConsent_必须被拒 凭证缺失、被改、过期、编号对不上、防跨站令牌不对、决定不明 —— 都不签;
// 每条配一个对照 (同一个凭证带对参数能通过)。
func TestConsent_必须被拒(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	csrf := csrfOf(t, f.show(id, "", c).Body.String())
	form := func(mut func(url.Values)) url.Values {
		v := url.Values{"ticket": {id}, "csrf": {csrf}, "decision": {"allow"}}
		mut(v)
		return v
	}
	tampered := *c
	// 改认证标签 (最后一段) 的第一个字符: 每一位都是数据; 改末尾几个字符可能只动了多余的位
	i := strings.LastIndexByte(c.Value, '.') + 1
	tampered.Value = c.Value[:i] + map[bool]string{true: "B", false: "A"}[c.Value[i] == 'A'] + c.Value[i+1:]
	otherID, otherCookie := f.ask(t, "43")

	cases := map[string]*httptest.ResponseRecorder{
		"没带 cookie":          f.submit(form(func(url.Values) {})),
		"cookie 被改":          f.submit(form(func(url.Values) {}), &tampered),
		"防跨站令牌不对":            f.submit(form(func(v url.Values) { v.Set("csrf", strings.Repeat("0", 64)) }), c),
		"防跨站令牌为空":            f.submit(form(func(v url.Values) { v.Del("csrf") }), c),
		"编号不是本服务生成的形状":       f.submit(form(func(v url.Values) { v.Set("ticket", "../x") }), c),
		"编号对上的是另一个人的 cookie": f.submit(form(func(v url.Values) { v.Set("ticket", otherID) }), c),
		"决定不明":               f.submit(form(func(v url.Values) { v.Set("decision", "maybe") }), c),
	}
	for name, w := range cases {
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: 返回 %d, 期望 400", name, w.Code)
		}
	}
	if len(f.op.approved) != 0 || len(f.op.denied) != 0 || len(f.store.recs) != 0 {
		t.Fatalf("被拒的提交签了码或记了同意: %v %v %v", f.op.approved, f.op.denied, f.store.recs)
	}
	// 对照: 同一个凭证带对参数, 照常通过; 之后再交一次 (cookie 已清, 浏览器不会再带) 被拒
	if w := f.submit(form(func(url.Values) {}), c); w.Code != http.StatusFound {
		t.Fatalf("对照没通过: %d %s", w.Code, w.Body.String())
	}
	_ = otherCookie
}

// TestConsent_过期 凭证超过 5 分钟: 不认 (服务端自己判, 不信浏览器的 Max-Age)。
func TestConsent_过期(t *testing.T) {
	f := newFixture(t)
	value, err := f.gate.tickets.sealer.seal(consentTicket{UserID: "42", Next: testNext, CSRF: strings.Repeat("a", 64), Exp: time.Now().Add(-time.Second).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef"
	c := &http.Cookie{Name: consentCookiePrefix + id, Value: value}
	if w := f.show(id, "", c); w.Code != http.StatusBadRequest {
		t.Errorf("过期的凭证: %d", w.Code)
	}
	// 对照: 同样内容没过期就认
	value, _ = f.gate.tickets.sealer.seal(consentTicket{UserID: "42", Next: testNext, CSRF: strings.Repeat("a", 64), Exp: time.Now().Add(time.Minute).Unix()})
	c.Value = value
	if w := f.show(id, "", c); w.Code != http.StatusOK {
		t.Errorf("没过期的凭证: %d", w.Code)
	}
}

// TestConsent_两种凭证的密钥互相独立 「已授权的应用」页的凭证拿来当同意页的用, 解不开。
func TestConsent_两种凭证的密钥互相独立(t *testing.T) {
	f := newFixture(t)
	value, err := f.h.account.sealer.seal(consentTicket{UserID: "42", Next: testNext, CSRF: "a", Exp: time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef"
	if w := f.show(id, "", &http.Cookie{Name: consentCookiePrefix + id, Value: value}); w.Code != http.StatusBadRequest {
		t.Errorf("别的用途的凭证被同意页认了: %d", w.Code)
	}
}

// TestConsent_请求已失效与存储出错 停车的请求失效 → 说明页, 不签; 记不下同意 → 不签,
// 照规范回投 server_error (客户端与回调刚核对过), 不把人留在本站。
func TestConsent_请求已失效与存储出错(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	csrf := csrfOf(t, f.show(id, "", c).Body.String())

	f.store.err = errors.New("注入的数据库故障")
	if w := f.submit(url.Values{"ticket": {id}, "csrf": {csrf}, "decision": {"allow"}}, c); w.Code != http.StatusFound || !slices.Equal(f.op.denied, []string{"server_error"}) {
		t.Errorf("记不下同意时返回 %d、回投 %v, 期望回投 server_error", w.Code, f.op.denied)
	}
	if len(f.op.approved) != 0 {
		t.Error("没记下同意就签了码")
	}

	f.store.err = nil
	id, c = f.ask(t, "42")
	csrf = csrfOf(t, f.show(id, "", c).Body.String())
	f.op.err = errors.New("客户端已删除")
	if w := f.submit(url.Values{"ticket": {id}, "csrf": {csrf}, "decision": {"allow"}}, c); w.Code != http.StatusBadRequest {
		t.Errorf("请求失效时返回 %d", w.Code)
	}
	if w := f.show(id, "", c); w.Code != http.StatusBadRequest {
		t.Errorf("请求失效时显示同意页返回 %d", w.Code)
	}
	if len(f.op.approved) != 0 {
		t.Error("请求失效了还签码")
	}
}

// TestConsent_本机回调提醒 回调到本机: 页面上提醒, 不说「会记住」。
func TestConsent_本机回调提醒(t *testing.T) {
	f := newFixture(t)
	f.op.prompt.RedirectURI = "http://127.0.0.1:53682/callback"
	f.op.prompt.LocalRedirect = true
	id, c := f.ask(t, "42")
	w := f.show(id, "en", c)
	body := w.Body.String()
	if !strings.Contains(body, "Any program on this computer") || !strings.Contains(body, "127.0.0.1:53682") {
		t.Error("本机回调没有提醒")
	}
	if strings.Contains(body, "this is remembered") {
		t.Error("本机回调却说会记住")
	}
	// 对照: https 回调说会记住, 不提醒
	f.op.prompt.RedirectURI, f.op.prompt.LocalRedirect = "https://tp.example.test/cb", false
	id, c = f.ask(t, "42")
	body = f.show(id, "en", c).Body.String()
	if strings.Contains(body, "Any program on this computer") || !strings.Contains(body, "this is remembered") {
		t.Error("https 回调的页面文案不对")
	}
	if csp := w.Header().Get("Content-Security-Policy"); csp != securityheaders.ConsentContentSecurityPolicy() {
		t.Errorf("回调到本机的同意页, CSP 不对: %s", csp)
	}
}

// TestGate_Granted 同一人、同一客户端、同一资源、未撤销、范围包含 —— 缺一不可。
func TestGate_Granted(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	const res = "https://api.example.test/mcp"
	_ = f.store.Insert(ctx, &Record{UserID: "1", ClientID: "tp", Resource: res, Scope: "a b"})
	check := func(user account.UserID, client, resource, scope string, want bool, why string) {
		t.Helper()
		if got, err := f.gate.Granted(ctx, user, client, resource, scope); err != nil || got != want {
			t.Errorf("%s: Granted = %v (%v), 期望 %v", why, got, err, want)
		}
	}
	check("1", "tp", res, "a", true, "范围是子集")
	check("1", "tp", res, "a b", true, "范围相同")
	check("1", "tp", res, "a c", false, "范围扩大")
	check("2", "tp", res, "a", false, "别人")
	check("1", "other", res, "a", false, "别的客户端")
	check("1", "tp", "", "a", false, "别的资源 (登录)")
	_, _ = f.store.RevokeActive(ctx, "1", "tp", res, time.Now())
	check("1", "tp", res, "a", false, "已撤销")
	f.store.err = errors.New("注入")
	if _, err := f.gate.Granted(ctx, "1", "tp", res, "a"); err == nil {
		t.Error("查询出错没有报出来")
	}
}

// TestConsent_同意页三种语言 每种语言渲染一次: 文案是那种语言的, 不露键名, 范围说明按语言取。
func TestConsent_同意页三种语言(t *testing.T) {
	f := newFixture(t)
	marks := map[string]struct{ heading, allow string }{
		"zh-CN": {"授权确认", "允许"},
		"ja":    {"アクセスの許可", "許可する"},
		"en":    {"Authorize access", "Allow"},
	}
	for _, lang := range f.bundle.Languages() {
		tag := lang.Tag()
		id, c := f.ask(t, "42")
		w := f.show(id, tag, c)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, marks[tag].heading) || !strings.Contains(body, ">"+marks[tag].allow+"<") {
			t.Errorf("%s: 同意页不是这种语言 (%d)", tag, w.Code)
		}
		if !strings.Contains(body, `<html lang="`+tag+`">`) {
			t.Errorf("%s: html lang 不对", tag)
		}
		assertNoKeyLeak(t, tag, body)
		for other, m := range marks {
			if other != tag && strings.Contains(body, m.heading) {
				t.Errorf("%s: 混进了 %s 的文案", tag, other)
			}
		}
	}
	// 范围说明按语言取; 没有这种语言的说明时只显示名字
	id, c := f.ask(t, "42")
	if body := f.show(id, "ja", c).Body.String(); !strings.Contains(body, "データを読む") {
		t.Error("日文页面没用日文的范围说明")
	}
	id, c = f.ask(t, "42")
	if body := f.show(id, "zh-CN", c).Body.String(); strings.Contains(body, "Read your data") || strings.Contains(body, "データを読む") {
		t.Error("没有中文说明时用了别的语言的说明")
	}
	// ui_locales 优先于浏览器语言
	f.op.prompt.UILocales = "ja"
	id, c = f.ask(t, "42")
	if body := f.show(id, "en", c).Body.String(); !strings.Contains(body, marks["ja"].heading) {
		t.Error("ui_locales=ja 没有生效")
	}
}

// TestConsent_登录请求列身份范围 登录请求 (不带资源): 身份类范围用内置说明。
func TestConsent_登录请求列身份范围(t *testing.T) {
	f := newFixture(t)
	f.op.prompt.Resource, f.op.prompt.ResourceName, f.op.prompt.Scope = "", "", "openid email offline_access"
	f.op.prompt.Scopes = []ScopeInfo{{Name: "openid"}, {Name: "email"}, {Name: "offline_access"}}
	id, c := f.ask(t, "42")
	body := f.show(id, "en", c).Body.String()
	for _, want := range []string{"wants to know who you are", "Confirm who you are", "Your email address", "Keep access while you are away"} {
		if !strings.Contains(body, want) {
			t.Errorf("登录请求的同意页缺 %q", want)
		}
	}
}

var keyLike = regexp.MustCompile(`[>\s](login|notice|privacy|common|brand|consent|apps|scope)\.[a-z_0-9.]+[<\s]`)

func assertNoKeyLeak(t *testing.T, what, body string) {
	t.Helper()
	if m := keyLike.FindString(body); m != "" {
		t.Errorf("%s: 页面露出了文案键 %q", what, m)
	}
}

// TestNewHandler_登录页地址必填 没给登录页地址的同意页建不起来。
func TestNewHandler_登录页地址必填(t *testing.T) {
	f := newFixture(t)
	full := f.h.deps
	for name, mutate := range map[string]func(*LoginLinks){
		"缺 Resume":        func(l *LoginLinks) { l.Resume = nil },
		"缺 InternalError": func(l *LoginLinks) { l.InternalError = "" },
		"缺 Banned":        func(l *LoginLinks) { l.Banned = "" },
	} {
		d := full
		mutate(&d.Login)
		if _, err := NewHandler(d); err == nil {
			t.Errorf("%s: 建成了", name)
		}
	}
	if _, err := NewHandler(full); err != nil {
		t.Errorf("给全了却建不起来: %v", err)
	}
}

// 登录完成的时刻跟着凭证走, 不论在同意页上停留多久、有没有重新显示过; 加上这一项之前发的凭证照样认, 时刻交零值。
func TestConsent_登录时刻原样带到签码(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	allow := func(id string, c *http.Cookie) *httptest.ResponseRecorder {
		return f.submit(url.Values{"ticket": {id}, "csrf": {csrfOf(t, f.show(id, "", c).Body.String())}, "decision": {"allow"}}, c)
	}
	allow(id, c)
	if len(f.op.signedInAt) != 1 || !f.op.signedInAt[0].Equal(testSignedInAt) {
		t.Errorf("签码时的登录时刻 = %v, 期望 %v", f.op.signedInAt, testSignedInAt)
	}
	value, err := f.h.consents.sealer.seal(map[string]any{"u": "42", "n": testNext, "c": strings.Repeat("a", 64), "e": time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	id = "0123456789abcdef"
	allow(id, &http.Cookie{Name: consentCookiePrefix + id, Value: value})
	if len(f.op.signedInAt) != 2 || !f.op.signedInAt[1].IsZero() {
		t.Errorf("之前的凭证: %v", f.op.signedInAt)
	}
}
