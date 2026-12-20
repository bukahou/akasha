package localapp_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/localapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 黑盒测试: 一切经 HTTP (应用的路由), 码从发信替身里取。地址、口令都是编的。

const (
	adminInitial  = "initial admin passphrase"
	adminPassword = "the admin's own passphrase"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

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

type testApp struct {
	t   *testing.T
	db  *sql.DB
	app *localapp.App
	srv *httptest.Server
	box *localapp.Outbox
	clk *clock
	ev  *recorder
}

// newTestApp 一个跑在临时 SQLite 上的应用 (口令哈希用最小参数: 测试不关心哈希强度)。
// 时钟从现在开始、只往前拨 (access 令牌的过期由 JWT 库按墙上时间判)。
func newTestApp(t *testing.T, mutate ...func(*localapp.Config)) *testApp {
	t.Helper()
	ctx := context.Background()
	db := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(ctx, db, localapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	ta := &testApp{t: t, db: db, box: localapp.NewOutbox(), clk: &clock{t: time.Now().UTC().Truncate(time.Second)}, ev: &recorder{}}
	var handler http.Handler
	ta.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(ta.srv.Close)
	cfg := localapp.Config{
		BaseURL: ta.srv.URL, DB: db, Secret: []byte("an example root secret, 32+ bytes long"), Mail: ta.box,
		Admin:    localapp.BootstrapAdmin{Username: "root", Email: "root@example.com", Password: adminInitial},
		Password: localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1},
		Events:   ta.ev.observe, Clock: ta.clk.now, Logger: slog.New(slog.DiscardHandler),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	app, err := localapp.New(ctx, cfg)
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	ta.app, handler = app, app.Handler()
	return ta
}

// client 一台设备 (自己的 cookie 罐; access 令牌放在内存里)。
type client struct {
	t      *testing.T
	ta     *testApp
	http   *http.Client
	access string
	// header 每个请求都带的头 (来源、跨站等)
	header http.Header
}

func (ta *testApp) newClient() *client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		ta.t.Fatal(err)
	}
	return &client{t: ta.t, ta: ta, http: &http.Client{Jar: jar, Timeout: 10 * time.Second}, header: http.Header{}}
}

// reply 一个响应 (各接口的字段并在一起)。
type reply struct {
	Status      int
	Header      http.Header
	State       string   `json:"state"`
	Flow        string   `json:"flow"`
	Actions     []string `json:"actions"`
	Offered     []string `json:"offered"`
	AccessToken string   `json:"access_token"`
	SessionID   string   `json:"session_id"`
	Error       string   `json:"error"`
	Dimension   string   `json:"dimension"`
	Problems    []struct {
		Problem string `json:"problem"`
	} `json:"problems"`
	Identifier      string `json:"identifier"`
	Code            string `json:"code"`
	UserID          string `json:"user_id"`
	Role            string `json:"role"`
	Email           string `json:"email"`
	RevokedSessions int    `json:"revoked_sessions"`
	Raw             []byte
}

// do 发一个请求; 响应里有新的 access 令牌就换上。
func (c *client) do(method, path string, body any) reply {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.ta.srv.URL+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	for k, v := range c.header {
		req.Header[k] = slices.Clone(v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.access != "" {
		req.Header.Set("Authorization", "Bearer "+c.access)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := reply{Status: resp.StatusCode, Header: resp.Header}
	if out.Raw, err = io.ReadAll(resp.Body); err != nil {
		c.t.Fatal(err)
	}
	if len(out.Raw) > 0 && out.Raw[0] == '{' {
		if err := json.Unmarshal(out.Raw, &out); err != nil {
			c.t.Fatalf("%s %s: 响应不是 JSON: %s", method, path, out.Raw)
		}
	}
	if out.AccessToken != "" {
		c.access = out.AccessToken
	}
	return out
}

func (c *client) post(path string, body any) reply {
	c.t.Helper()
	return c.do(http.MethodPost, path, body)
}

func (c *client) get(path string) reply {
	c.t.Helper()
	return c.do(http.MethodGet, path, nil)
}

// refreshCookie 罐里的 refresh cookie (只发往 /session/ 下)。
func (c *client) refreshCookie() string {
	u, err := url.Parse(c.ta.srv.URL + "/session/refresh")
	if err != nil {
		c.t.Fatal(err)
	}
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "app_refresh" {
			return ck.Value
		}
	}
	return ""
}

// want 状态与错误码应当是这样 (错误码为空 = 不检查)。
func (r reply) want(t *testing.T, status int, code string) reply {
	t.Helper()
	if r.Status != status || (code != "" && r.Error != code) {
		t.Fatalf("期望 %d %s, 得到 %d %s", status, code, r.Status, r.Raw)
	}
	return r
}

// done 流程走完、拿到了会话。
func (r reply) done(t *testing.T) reply {
	t.Helper()
	if r.Status != http.StatusOK || r.State != string(localaccount.StepDone) || r.AccessToken == "" {
		t.Fatalf("期望走完并拿到会话, 得到 %d %s", r.Status, r.Raw)
	}
	return r
}

// mailTo 等一封 since 之后发给 to 的信 (库在请求之外投递)。
func (ta *testApp) mailTo(since int, to string, match func(messages.Message) bool) messages.Message {
	ta.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, err := ta.box.WaitFor(ctx, since, func(m messages.Message) bool { return m.To == to && match(m) })
	if err != nil {
		ta.t.Fatalf("等不到发给 %s 的信: %v (已有 %+v)", to, err, ta.box.Since(since))
	}
	return m
}

func purpose(p messages.Purpose) func(messages.Message) bool {
	return func(m messages.Message) bool { return m.Purpose == p && m.Code != "" }
}

func notice(n messages.Notice) func(messages.Message) bool {
	return func(m messages.Message) bool { return m.Notice == n }
}

// register 自助注册一个账号, 返回已登录的设备。
func (ta *testApp) register(username, email, password string) *client {
	ta.t.Helper()
	c := ta.newClient()
	mark := ta.box.Mark()
	c.post("/register/start", map[string]string{"username": username, "email": email}).want(ta.t, http.StatusAccepted, "")
	code := ta.mailTo(mark, email, purpose(messages.PurposeRegister)).Code
	c.post("/register/complete", map[string]string{"username": username, "email": email, "code": code, "password": password}).done(ta.t)
	return c
}

// signIn 用口令登录 (没有待办), 返回已登录的设备。
func (ta *testApp) signIn(identifier, password string) *client {
	ta.t.Helper()
	c := ta.newClient()
	c.post("/signin", map[string]string{"identifier": identifier, "password": password}).done(ta.t)
	return c
}

// admin 第一个管理员登录 (首次登录改口令), 返回已登录的设备。
func (ta *testApp) admin() *client {
	ta.t.Helper()
	c := ta.newClient()
	r := c.post("/signin", map[string]string{"identifier": "root", "password": adminInitial})
	if r.State == string(localaccount.StepNeedAction) {
		r = c.post("/signin/action", map[string]string{"flow": r.Flow, "new_password": adminPassword})
	} else {
		r = c.post("/signin", map[string]string{"identifier": "root", "password": adminPassword})
	}
	r.done(ta.t)
	return c
}

// leftovers 本地账号模块的表里还留着这个用户的几行 (口令、会话、主体是用户编号的码)。注销之后应为 0:
// 库的表没有外键连应用的用户表, 绕开注销编排直接删用户行, 这些就留下了。
func (ta *testApp) leftovers(userID string) int {
	ta.t.Helper()
	var n int
	err := ta.db.QueryRow(`SELECT (SELECT COUNT(*) FROM idp_local_passwords WHERE user_id = ?)
		+ (SELECT COUNT(*) FROM idp_local_sessions WHERE user_id = ?) + (SELECT COUNT(*) FROM idp_local_codes WHERE subject = ?)`,
		userID, userID, userID).Scan(&n)
	if err != nil {
		ta.t.Fatal(err)
	}
	return n
}
