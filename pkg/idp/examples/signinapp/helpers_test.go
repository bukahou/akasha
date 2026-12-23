package signinapp_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 黑盒测试: 一切经 HTTP (应用的路由); 第三方登录走假上游 (协议部分是真的: state、PKCE、nonce、验 id_token),
// 码从发信替身里取。地址、口令都是编的。

const (
	upstreamName = "fake"
	// blockedPrefix 上游编号以它开头的新身份, 应用的准入不放行
	blockedPrefix = "blocked-"
)

type testApp struct {
	t   *testing.T
	db  *sql.DB
	app *signinapp.App
	srv *httptest.Server
	up  *fakeupstream.Server
	box *outbox
	ev  *recorder
}

// newTestApp 一个跑在临时 SQLite 上的应用 (口令哈希用最小参数: 测试不关心哈希强度)。
func newTestApp(t *testing.T, mutate ...func(*signinapp.Config)) *testApp {
	t.Helper()
	ctx := context.Background()
	db := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(ctx, db, signinapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	ta := &testApp{t: t, db: db, up: fakeupstream.New(t), box: newOutbox(), ev: &recorder{}}
	var handler http.Handler
	ta.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(ta.srv.Close)
	cfg := signinapp.Config{
		BaseURL: ta.srv.URL, DB: db, Secret: []byte("an example root secret, 32+ bytes long"),
		Upstreams: []federation.OIDCUpstream{{
			Name: upstreamName, IdentityKey: ta.up.URL, IssuerURL: ta.up.URL, ClientID: ta.up.ClientID, ClientSecret: ta.up.ClientSecret,
		}},
		AdmitSocial: func(_ context.Context, id account.UpstreamIdentity) bool {
			return !strings.HasPrefix(id.Subject, blockedPrefix)
		},
		Mail:     ta.box,
		Password: localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1},
		Events:   ta.ev.observe,
		Logger:   slog.New(slog.DiscardHandler),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	app, err := signinapp.NewSignInApp(ctx, cfg)
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	ta.app, handler = app, app.Handler()
	discoverCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := app.SocialLogin().DiscoverUpstream(discoverCtx, upstreamName); err != nil {
		t.Fatalf("取假上游的发现文档失败: %v", err)
	}
	return ta
}

// browser 一个浏览器: 带 cookie, 不自动跟随跳转。
type browser struct {
	t      *testing.T
	ta     *testApp
	client *http.Client
}

func (ta *testApp) newBrowser() *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		ta.t.Fatal(err)
	}
	return &browser{t: ta.t, ta: ta, client: &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// page 一个响应 (正文已读完)。
type page struct {
	Status   int
	Location string
	Body     string
}

func (b *browser) do(req *http.Request) page {
	b.t.Helper()
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return page{Status: resp.StatusCode, Location: resp.Header.Get("Location"), Body: string(body)}
}

// get 打开一个地址; 本站路径前面补上应用的地址。
func (b *browser) get(target string) page {
	b.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = b.ta.srv.URL + target
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.do(req)
}

// post 提交一个表单; header 是另加的请求头 (跨站的测试用)。
func (b *browser) post(path string, form url.Values, header ...string) page {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.ta.srv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return b.do(req)
}

// want 状态应当是这样。
func (p page) want(t *testing.T, status int) page {
	t.Helper()
	if p.Status != status {
		t.Fatalf("期望 %d, 得到 %d (Location %q) %s", status, p.Status, p.Location, p.Body)
	}
	return p
}

var buttonRE = regexp.MustCompile(`href="(/auth/federation/` + upstreamName + `/start[^"]*)"`)

// socialSignIn 在登录页点「用 fake 登录」: 出发 → 假上游 (登录的人是 user) → 回调。返回回调的响应。
func (b *browser) socialSignIn(user conformance.TestUser) page {
	b.t.Helper()
	return b.get(b.socialCallback(user))
}

// socialCallback 同 socialSignIn, 停在回调之前: 返回上游把浏览器送回来的那个回调地址 (还没打开)。
func (b *browser) socialCallback(user conformance.TestUser) string {
	b.t.Helper()
	login := b.get("/login").want(b.t, http.StatusOK)
	m := buttonRE.FindStringSubmatch(login.Body)
	if m == nil {
		b.t.Fatalf("登录页上没有上游的按钮: %s", login.Body)
	}
	toUpstream := b.get(html.UnescapeString(m[1])).want(b.t, http.StatusFound)
	authorize, err := url.Parse(toUpstream.Location)
	if err != nil || !strings.HasPrefix(toUpstream.Location, b.ta.up.URL+"/") {
		b.t.Fatalf("按钮没有把人送去上游: %q (%v)", toUpstream.Location, err)
	}
	b.ta.up.Approve(authorize.Query().Get("state"), user)
	return b.get(toUpstream.Location).want(b.t, http.StatusFound).Location
}

// signedInAs 首页上显示的已登录的人 (没登录时为空串)。
func (b *browser) signedInAs() string {
	b.t.Helper()
	home := b.get("/").want(b.t, http.StatusOK)
	_, rest, ok := strings.Cut(home.Body, "<h1>你好, ")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "</h1>")
	return html.UnescapeString(name)
}

// newUpstreamUser 一个每次都不同的上游用户 (邮箱已验证)。
func newUpstreamUser(prefix string) conformance.TestUser {
	key := prefix + strings.ToLower(rand.Text())
	return conformance.TestUser{Key: key, Email: key + "@example.test", Name: "Social " + key}
}

// register 自助注册一个本地账号, 返回已登录的浏览器。
func (ta *testApp) register(username, email, password string) *browser {
	ta.t.Helper()
	b := ta.newBrowser()
	mark := ta.box.mark()
	b.post("/register/start", url.Values{"username": {username}, "email": {email}}).want(ta.t, http.StatusOK)
	code := ta.mailTo(mark, email, messages.PurposeRegister).Code
	b.post("/register/complete", url.Values{"username": {username}, "email": {email}, "code": {code}, "password": {password}}).
		want(ta.t, http.StatusSeeOther)
	return b
}

// passwordSignIn 用口令登录。
func (b *browser) passwordSignIn(identifier, password string, header ...string) page {
	b.t.Helper()
	return b.post("/login/password", url.Values{"identifier": {identifier}, "password": {password}}, header...)
}

// mailTo 等一封 since 之后发给 to、用途是 purpose 的信 (库在请求之外投递)。
func (ta *testApp) mailTo(since int, to string, purpose messages.Purpose) messages.Message {
	ta.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, err := ta.box.waitFor(ctx, since, func(m messages.Message) bool { return m.To == to && m.Purpose == purpose && m.Code != "" })
	if err != nil {
		ta.t.Fatalf("等不到发给 %s 的信: %v", to, err)
	}
	return m
}

// userIDByEmail 某一种账号里用这个邮箱的那个账号的编号 (没有时为空串)。
func (ta *testApp) userIDByEmail(kind, email string) account.UserID {
	ta.t.Helper()
	var id string
	err := ta.db.QueryRow(`SELECT id FROM app_users WHERE kind = ? AND email = ?`, kind, email).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		ta.t.Fatal(err)
	}
	return account.UserID(id)
}

// count 一条计数查询的结果。
func (ta *testApp) count(query string, args ...any) int {
	ta.t.Helper()
	var n int
	if err := ta.db.QueryRow(query, args...).Scan(&n); err != nil {
		ta.t.Fatal(err)
	}
	return n
}

// outbox 内存里的发信替身: 记下库要发的每一封信。
type outbox struct {
	mu      sync.Mutex
	sent    []messages.Message
	changed chan struct{}
}

func newOutbox() *outbox { return &outbox{changed: make(chan struct{})} }

func (o *outbox) SendMessage(_ context.Context, m messages.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, m)
	close(o.changed)
	o.changed = make(chan struct{})
	return nil
}

func (o *outbox) mark() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.sent)
}

func (o *outbox) waitFor(ctx context.Context, since int, match func(messages.Message) bool) (messages.Message, error) {
	for {
		o.mu.Lock()
		for _, m := range o.sent[since:] {
			if match(m) {
				o.mu.Unlock()
				return m, nil
			}
		}
		changed := o.changed
		o.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return messages.Message{}, ctx.Err()
		}
	}
}

// recorder 记下两个入口的事件。
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) observe(_ context.Context, e audit.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) find(k audit.Kind) []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []audit.Event
	for _, e := range r.events {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}
