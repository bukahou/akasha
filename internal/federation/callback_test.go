package federation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// callback 是整个登录流程里分支最多的一处: 上游取消 / 上游报错 / state 失效 / 缺 code /
// 换票失败 / 账号被封 / 正常完成, 各条路各有各的归宿。
//
// 上游用本地的假 OIDC 服务 (fakeUpstream), 协议部分走真实的 pkg/idp/rp ——
// 状态 cookie、PKCE、nonce 都是真的。走不到 account 的几条不需要数据库;
// 只有"正常完成"与"账号被封"要真实用户, 那两条需要数据库。

// spyBridge 记录 op 侧被怎么调用 —— 认证的最终归宿就体现在这两个回调上。
type spyBridge struct {
	completed  []int64  // Complete 拿到的 userID
	denied     []string // Deny 拿到的 errCode
	deniedDesc []string // Deny 拿到的说明 (会进协议字段 error_description)
	lastNext   string
}

func spySafeNext(n string) bool { return strings.HasPrefix(n, "/authorize?") }

func (s *spyBridge) bridge() OPBridge {
	return OPBridge{
		Complete: func(_ http.ResponseWriter, _ *http.Request, next string, userID int64) {
			s.completed = append(s.completed, userID)
			s.lastNext = next
		},
		Deny: func(_ http.ResponseWriter, _ *http.Request, next, errCode, desc string) {
			s.denied = append(s.denied, errCode)
			s.deniedDesc = append(s.deniedDesc, desc)
			s.lastNext = next
		},
		SafeNext: spySafeNext,
	}
}

// fedFixture 一套可用的 handler + 走完 start 拿到的 state/cookie。
type fedFixture struct {
	mux      *http.ServeMux
	upstream *fakeUpstream
	provider *OIDCProvider
	spy      *spyBridge
	state    string
	authURL  url.Values // 发往上游授权页的参数
	cookies  []*http.Cookie
}

const fixtureNext = "/authorize?client_id=geass"

func newFedFixture(t *testing.T, accounts *account.Service) *fedFixture {
	t.Helper()
	f := newFedHandler(t, accounts)
	if err := f.provider.Discover(t.Context()); err != nil {
		t.Fatalf("取假上游的发现文档失败: %v", err)
	}
	f.start(t, fixtureNext)
	return f
}

// newFedHandler 装好 handler, 但不取发现文档、不走 start。
func newFedHandler(t *testing.T, accounts *account.Service) *fedFixture {
	t.Helper()
	up := newFakeUpstream(t)
	spy := &spyBridge{}
	provider := newTestProvider(t, up, spySafeNext, false)
	mux := http.NewServeMux()
	newTestHandler(t, Deps{Registry: NewRegistry(provider), Accounts: accounts, OP: spy.bridge()}).Register(mux)
	return &fedFixture{mux: mux, upstream: up, provider: provider, spy: spy}
}

// start 走一遍 start: 浏览器被送去上游授权页, 带着状态 cookie。
func (f *fedFixture) start(t *testing.T, next string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/federation/fake/start?next="+url.QueryEscape(next), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("start 返回 %d, 期望 302", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, f.upstream.srv.URL+"/auth?") {
		t.Fatalf("start 没有送去上游授权页: %q", loc)
	}
	f.authURL = f.upstream.sawAuthURL(t, loc)
	f.state = f.authURL.Get("state")
	f.cookies = w.Result().Cookies()
	if len(f.cookies) != 1 {
		t.Fatalf("start 写了 %d 个 cookie, 期望 1 个联邦状态 cookie", len(f.cookies))
	}
	return w
}

// callback 发起一次回调请求, 带上 start 阶段拿到的 cookie。
func (f *fedFixture) callback(query string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/federation/fake/callback?"+query, nil)
	for _, c := range f.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func locationOf(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("回跳地址不是合法 URL: %q", w.Header().Get("Location"))
	}
	return u
}

// TestCallback_UpstreamCancel ⭐ 用户取消 → 回登录页且【保住 next】; 状态 cookie 不动。
func TestCallback_UpstreamCancel(t *testing.T) {
	f := newFedFixture(t, nil)

	w := f.callback("error=access_denied&state=" + f.state)
	u := locationOf(t, w)

	if u.Path != "/login" {
		t.Errorf("回跳到 %s, 期望 /login", u.Path)
	}
	if u.Query().Get("error") != ReasonCancelled {
		t.Errorf("原因码 = %q, 期望 cancelled", u.Query().Get("error"))
	}
	if next := u.Query().Get("next"); next != fixtureNext {
		t.Errorf("next = %q, 期望保住停车的授权请求\n"+
			"  丢了它, 用户重试成功后也回不到原应用", next)
	}
	if len(f.spy.completed) != 0 {
		t.Error("取消却调用了 Complete —— 未认证的人拿到了授权码")
	}
	// 取消不消费状态: cookie 留着自然过期 (与 pkg/idp/rp 的 Flow 同一种做法)
	if n := len(w.Result().Cookies()); n != 0 {
		t.Errorf("取消时写了 %d 个 cookie, 期望不动状态 cookie", n)
	}
}

// TestCallback_UpstreamError 上游报告 access_denied 以外的错误 → 上游失败 (可重试), 不是"已取消"。
func TestCallback_UpstreamError(t *testing.T) {
	for _, code := range []string{"server_error", "temporarily_unavailable", "invalid_request"} {
		f := newFedFixture(t, nil)
		u := locationOf(t, f.callback("error="+code+"&state="+f.state))
		if u.Query().Get("error") != ReasonUpstream {
			t.Errorf("error=%s: 原因码 = %q, 期望 upstream", code, u.Query().Get("error"))
		}
		if u.Query().Get("next") != fixtureNext {
			t.Errorf("error=%s: 没保住 next", code)
		}
	}
}

// TestCallback_StateFailure state 校验失败无处可回, 留在本站是对的。
func TestCallback_StateFailure(t *testing.T) {
	f := newFedFixture(t, nil)

	// 用一个对不上的 state (cookie 里那个是另一个值)
	w := f.callback("code=xyz&state=totally-different-state")
	u := locationOf(t, w)

	if u.Query().Get("error") != ReasonState {
		t.Errorf("原因码 = %q, 期望 state", u.Query().Get("error"))
	}
	if u.Query().Has("next") {
		t.Error("state 失效时不该带 next —— 上下文本身就丢了, 那个值不可信")
	}
	if len(f.spy.completed) != 0 {
		t.Error("state 校验失败却调用了 Complete —— CSRF 防线失效")
	}
	if _, token := f.upstream.hits(); token != 0 {
		t.Error("state 校验失败却去上游换了票 —— state 必须先于 code")
	}
}

// TestCallback_MissingCookie ⭐ 登录 CSRF: 回调带着合法的 state, 浏览器里却没有那个 cookie。
//
// 攻击者用自己的账号走完上游授权, 拿到回调 URL 但不访问, 转而诱导受害者点击。
// 受害者的浏览器里【没有】对应的 cookie —— 若此处放行, 受害者就会被登入攻击者的账号。
func TestCallback_MissingCookie(t *testing.T) {
	f := newFedFixture(t, nil)
	f.cookies = nil

	u := locationOf(t, f.callback("code=xyz&state="+f.state))
	if u.Query().Get("error") != ReasonState {
		t.Errorf("原因码 = %q, 期望 state", u.Query().Get("error"))
	}
	if _, token := f.upstream.hits(); token != 0 {
		t.Error("没有状态 cookie 却去上游换了票")
	}
}

// TestCallback_MissingCode 上游没给 code。
func TestCallback_MissingCode(t *testing.T) {
	f := newFedFixture(t, nil)

	u := locationOf(t, f.callback("state="+f.state))
	if u.Query().Get("error") != ReasonUpstream {
		t.Errorf("原因码 = %q, 期望 upstream", u.Query().Get("error"))
	}
	if u.Query().Get("next") != fixtureNext {
		t.Error("缺 code 时应保住 next —— 这是可重试的失败")
	}
}

// TestCallback_ExchangeFailure 换票失败同样可重试, next 要留着。
func TestCallback_ExchangeFailure(t *testing.T) {
	f := newFedFixture(t, nil)
	f.upstream.set(func(u *fakeUpstream) { u.tokenFails = true })

	u := locationOf(t, f.callback("code=xyz&state="+f.state))
	if u.Query().Get("error") != ReasonUpstream {
		t.Errorf("原因码 = %q, 期望 upstream", u.Query().Get("error"))
	}
	if u.Query().Get("next") != fixtureNext {
		t.Error("换票失败时应保住 next")
	}
}

// TestCallback_PassesPKCE ⭐ 兑换时出示的 verifier 必须与授权时发出的 challenge 对得上。
//
// verifier 生成在 start、保管在状态 cookie、使用在 callback —— 中间隔着一整个
// 上游往返。传丢了上游会拒绝兑换 (假上游按 RFC 7636 核对)。
func TestCallback_PassesPKCE(t *testing.T) {
	f := newFedFixture(t, nil)
	f.upstream.set(func(u *fakeUpstream) { u.tokenFails = true }) // 核对完 PKCE 再拒, 不必走到建号

	if f.authURL.Get("code_challenge_method") != "S256" || f.authURL.Get("code_challenge") == "" {
		t.Fatalf("授权页地址没带 S256 的 PKCE: %v", f.authURL)
	}
	f.callback("code=xyz&state=" + f.state)
	if !f.upstream.lastVerifierMatched() {
		t.Error("兑换时出示的 verifier 与授权时的 challenge 对不上 —— 上游侧 PKCE 失效")
	}
}

// TestCallback_NonceMismatch ⭐ 上游 id_token 里的 nonce 与本次流程发出的不一致 → 拒绝。
// 少了这一步, 一张从别处拿到的上游 id_token 就能拿来冒充该用户登录。
func TestCallback_NonceMismatch(t *testing.T) {
	f := newFedFixture(t, nil)
	f.upstream.set(func(u *fakeUpstream) { u.wrongNonce = true })

	u := locationOf(t, f.callback("code=xyz&state="+f.state))
	if u.Query().Get("error") != ReasonUpstream {
		t.Errorf("原因码 = %q, 期望 upstream", u.Query().Get("error"))
	}
	if len(f.spy.completed) != 0 {
		t.Error("nonce 对不上却调用了 Complete")
	}
}

// TestCallback_UnknownProvider 未注册的上游返回 404, 不进任何后续逻辑。
func TestCallback_UnknownProvider(t *testing.T) {
	f := newFedFixture(t, nil)

	for _, path := range []string{"/federation/nonexistent/callback?code=x", "/federation/nonexistent/start"} {
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s 返回 %d, 期望 404", path, w.Code)
		}
	}
}

// ---- 以下两条需要真实用户, 因此需要数据库 (开库规则见 storagetest 包) ----

func accountsForTest(t *testing.T) (*account.Service, *gorm.DB) {
	t.Helper()
	db := storagetest.Open(t)
	return account.NewService(storage.NewAccountStore(db)), db
}

// uniqueSubject 给假上游一个本次运行独有的 subject, 并登记清理。
func uniqueSubject(t *testing.T, db *gorm.DB, up *fakeUpstream) account.UpstreamIdentity {
	t.Helper()
	subject := fmt.Sprintf("fed-cb-%d", time.Now().UnixNano())
	up.set(func(u *fakeUpstream) { u.identity.subject = subject })
	internalID := account.DeriveInternalID("fake", subject)
	t.Cleanup(func() {
		db.Exec("DELETE fi FROM federated_identities fi JOIN users u ON fi.user_id = u.id WHERE u.internal_id = ?", internalID)
		db.Exec("DELETE FROM users WHERE internal_id = ?", internalID)
	})
	return account.UpstreamIdentity{
		Provider: "fake", Subject: subject,
		Email: up.identity.email, EmailVerified: true, Name: up.identity.name, AvatarURL: up.identity.picture,
	}
}

// TestCallback_Success ⭐ 认证成功 → 调 Complete, 并把停车的 next 原样交回去; 状态 cookie 清掉。
func TestCallback_Success(t *testing.T) {
	accounts, db := accountsForTest(t)
	f := newFedFixture(t, accounts)
	uniqueSubject(t, db, f.upstream)

	w := f.callback("code=xyz&state=" + f.state)

	if len(f.spy.completed) != 1 {
		t.Fatalf("Complete 被调用 %d 次, 期望 1 次 (回跳到 %q)", len(f.spy.completed), w.Header().Get("Location"))
	}
	if f.spy.completed[0] == 0 {
		t.Error("Complete 拿到的 user_id 是 0 —— 身份裁决没落实")
	}
	if f.spy.lastNext != fixtureNext {
		t.Errorf("Complete 拿到的 next = %q, 期望是停车的那个授权请求", f.spy.lastNext)
	}
	if len(f.spy.denied) != 0 {
		t.Error("成功路径却调用了 Deny")
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		cleared = cleared || (strings.HasPrefix(c.Name, cookiePrefix) && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("成功之后没有清除状态 cookie")
	}
}

// TestCallback_SuccessWithoutNext 认证成功但没有任何应用在等 (在登录页没有 next 就点了上游):
// 去注入的说明页地址, 不调 Complete。
func TestCallback_SuccessWithoutNext(t *testing.T) {
	accounts, db := accountsForTest(t)
	up := newFakeUpstream(t)
	spy := &spyBridge{}
	provider := newTestProvider(t, up, spySafeNext, false)
	if err := provider.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	newTestHandler(t, Deps{Registry: NewRegistry(provider), Accounts: accounts, OP: spy.bridge(),
		AuthenticatedURL: "/notice-for-test?verified=1"}).Register(mux)
	f := &fedFixture{mux: mux, upstream: up, provider: provider, spy: spy}
	f.start(t, "")
	uniqueSubject(t, db, f.upstream)

	w := f.callback("code=xyz&state=" + f.state)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/notice-for-test?verified=1" {
		t.Errorf("没有去注入的说明页: %d %q", w.Code, w.Header().Get("Location"))
	}
	if len(f.spy.completed) != 0 {
		t.Error("没有 next 却调用了 Complete")
	}
}

// TestCallback_BannedGoesBackToRP ⭐ 账号被封 → 按规范回投 access_denied 给 RP。
//
// 重试没有意义, 换个 provider 也进不去 —— 把人留在 akasha 的裸页面上,
// RP 永远不知道发生了什么。
func TestCallback_BannedGoesBackToRP(t *testing.T) {
	accounts, db := accountsForTest(t)
	f := newFedFixture(t, accounts)
	id := uniqueSubject(t, db, f.upstream)

	// 先建号, 再封禁
	u, err := accounts.ResolveUpstreamIdentity(context.Background(), id)
	if err != nil {
		t.Fatalf("预置用户失败: %v", err)
	}
	if err := db.Table("users").Where("id = ?", u.ID).
		Update("status", account.StatusBanned).Error; err != nil {
		t.Fatalf("封禁失败: %v", err)
	}

	f.callback("code=xyz&state=" + f.state)

	if len(f.spy.denied) != 1 || f.spy.denied[0] != "access_denied" {
		t.Errorf("Deny 调用情况 = %v, 期望恰好一次 access_denied\n"+
			"  留在 akasha 的裸页面上, RP 永远不知道发生了什么", f.spy.denied)
	}
	if len(f.spy.completed) != 0 {
		t.Error("⚠️ 被封禁的账号仍然拿到了授权码")
	}
	if f.spy.lastNext != fixtureNext {
		t.Errorf("Deny 拿到的 next = %q, 回投需要它才知道往哪送", f.spy.lastNext)
	}
	// 说明会原样进 error_description: RFC 6749 §4.1.2.1 只允许 ASCII 可打印字符 (不含 " 与 \)
	for _, desc := range f.spy.deniedDesc {
		for _, r := range desc {
			if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
				t.Errorf("Deny 的说明含不允许的字符 %q: %q", r, desc)
				break
			}
		}
	}
}
