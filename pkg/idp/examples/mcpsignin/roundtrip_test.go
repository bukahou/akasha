// MCP 入口 (mcpaccess) 与第三方登录入口 (sociallogin) 接在一起: 程序来连接时用户还没登录, 绕上游一圈再回到允许页。
// 两个入口互不引用, 所以这条测试放在这里。在 SQLite、MySQL 8、TiDB 上各走一遍。
package mcpsignin_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/sociallogin"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

const (
	program  = "https://client.example.test/oauth/web"
	callback = "https://client.example.test/callback"
	verifier = "verifier-verifier-verifier-verifier-verifier-1"
)

type usable struct{ store account.Store }

func (u usable) AccountUsable(ctx context.Context, id account.UserID) (bool, error) {
	user, err := u.store.GetUserByID(ctx, id)
	return user.Usable(), err
}

type app struct {
	t      *testing.T
	srv    *httptest.Server
	up     *fakeupstream.Server
	access *mcpaccess.MCPAccess
	client *http.Client
	user   account.UserID // 现在登录的 (一个浏览器)
	next   []string       // 每次第三方登录回来时交回的 Next
}

func newApp(t *testing.T, db *sql.DB, d sqlstore.Dialect) *app {
	t.Helper()
	ctx := t.Context()
	if err := dbtest.ApplySteps(ctx, db, d.Migrations(sqlstore.ComponentAccounts), d.Migrations(sqlstore.ComponentMCPAccess)); err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.CheckSchema(ctx, db, d, sqlstore.ComponentMCPAccess); err != nil {
		t.Fatal(err)
	}
	accounts, err := sqlstore.NewAccounts(db, d)
	if err != nil {
		t.Fatal(err)
	}
	records, err := sqlstore.NewMCPRecords(db, d)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{t: t, up: fakeupstream.New(t)}
	mux := http.NewServeMux()
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	quiet := slog.New(slog.DiscardHandler)

	social, err := sociallogin.NewSocialLogin(sociallogin.Config{
		PublicURL: a.srv.URL, Mount: "/auth", Secret: strings.Repeat("s", 32), Accounts: accounts, Logger: quiet,
		Upstreams: []federation.OIDCUpstream{{Name: "fake", IdentityKey: a.up.URL, IssuerURL: a.up.URL, ClientID: a.up.ClientID, ClientSecret: a.up.ClientSecret}},
		AfterSignIn: func(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
			a.user, a.next = s.User.ID, append(a.next, s.Next)
			http.Redirect(w, r, "/after?"+s.Next, http.StatusFound)
		},
		Failed: func(w http.ResponseWriter, _ *http.Request, f federation.UpstreamFailure) {
			http.Error(w, "登录没成功: "+f.Reason, http.StatusBadGateway)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	social.Register(mux)
	if err := social.DiscoverUpstream(ctx, "fake"); err != nil {
		t.Fatal(err)
	}

	docs := clientmetatest.NewServer(t)
	docs.ServeJSON(`{"client_id":"`+program+`","client_name":"Claude","redirect_uris":["`+callback+`"]}`, "")
	trusted, err := clientmeta.ParseTrustedPrefixes([]string{"https://client.example.test/oauth/"})
	if err != nil {
		t.Fatal(err)
	}
	a.access, err = mcpaccess.NewMCPAccess(mcpaccess.Config{
		Issuer: a.srv.URL, Mount: "/connect", Secret: strings.Repeat("m", 32), TrustedPrograms: trusted, Logger: quiet,
		Server:   mcpaccess.Server{URL: a.srv.URL + "/mcp", Name: "示例应用", Scopes: []resource.Scope{{Name: "read"}}, InitialScopes: []string{"read"}},
		Accounts: usable{accounts}, Records: records,
		// 没登录的先去登录: 允许页的地址整个放进登录的 next
		RequestPage:       func(handle string) string { return "/connect/confirm?request=" + url.QueryEscape(handle) },
		DocumentTransport: mcpaccess.DocumentTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.access.Register(mux)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	a.client = &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(func() { a.client.CloseIdleConnections() })
	mux.HandleFunc("GET /signin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, social.StartURL("fake", r.URL.Query().Get("next")), http.StatusFound)
	})
	return a
}

// location 打开一个地址, 返回被送去哪里。
func (a *app) location(target string) string {
	a.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = a.srv.URL + target
	}
	res, err := a.client.Get(target)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		a.t.Fatalf("%.200s: %d, 期望 302", target, res.StatusCode)
	}
	return res.Header.Get("Location")
}

// signInWith 用第三方登录, 登录之后要回到 next; 返回真的回到了哪里。
func (a *app) signInWith(next string) string {
	a.t.Helper()
	toUpstream := a.location(a.location("/signin?next=" + url.QueryEscape(next)))
	u, err := url.Parse(toUpstream)
	if err != nil {
		a.t.Fatal(err)
	}
	a.up.Approve(u.Query().Get("state"), conformance.TestUser{Key: "someone", Email: "someone@example.test", Name: "Someone"})
	a.location(a.location(toUpstream))
	return a.next[len(a.next)-1]
}

// longestRequest 授权端点收得下的最长的请求: 查询串正好 op.MaxAuthorizeQueryLength 字节, 多出来的都放在 state 里。
func (a *app) longestRequest() (raw, state string) {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {program}, "redirect_uri": {callback}, "resource": {a.srv.URL + "/mcp"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "scope": {"read"}, "state": {""}}
	state = strings.Repeat("s", op.MaxAuthorizeQueryLength-len(q.Encode()))
	q.Set("state", state)
	return q.Encode(), state
}

func (a *app) token(form url.Values) (status int, access, refresh string) {
	a.t.Helper()
	res, err := a.client.PostForm(a.srv.URL+"/connect/token", form)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	var body struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		a.t.Fatal(err)
	}
	return res.StatusCode, body.Access, body.Refresh
}

func TestLongestRequest_绕第三方登录一圈还接得上(t *testing.T) {
	for _, b := range []struct {
		name string
		d    sqlstore.Dialect
		open func(t *testing.T) *sql.DB
	}{
		{"sqlite", sqlstore.SQLite, func(t *testing.T) *sql.DB { return dbtest.SQLite(t) }},
		{"mysql", sqlstore.MySQL, func(t *testing.T) *sql.DB { return dbtest.Scratch(t, dbtest.MySQL) }},
		{"tidb", sqlstore.MySQL, func(t *testing.T) *sql.DB { return dbtest.Scratch(t, dbtest.TiDB) }},
	} {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			a := newApp(t, b.open(t), b.d)
			raw, state := a.longestRequest()
			if len(raw) != op.MaxAuthorizeQueryLength {
				t.Fatalf("前提不成立: 查询串 %d 字节", len(raw))
			}
			confirm := a.location("/connect/authorize?" + raw)
			// 阳性对照: 请求自己带在地址里的话 (base64 之后), 往返状态的 cookie 放不下, 登录之后回不到允许页
			if back := a.signInWith("/connect/confirm?request=" + base64.RawURLEncoding.EncodeToString([]byte(raw)) + strings.Repeat("x", 80)); back != "" {
				t.Errorf("前提不成立: 这么长的 next 也交回来了 (%d 字节)", len(back))
			}
			if back := a.signInWith(confirm); back != confirm {
				t.Fatalf("登录之后应回到 %q, 得到 %q", confirm, back)
			}

			u, err := url.Parse(confirm)
			if err != nil {
				t.Fatal(err)
			}
			c, err := a.access.ContinueRequest(ctx, u.Query().Get("request"), a.user)
			if err != nil || c.Prompt == nil {
				t.Fatalf("接着走: %+v (%v)", c, err)
			}
			decision, err := a.access.Allow(ctx, c.Prompt.Ticket, a.user)
			if err != nil {
				t.Fatal(err)
			}
			target := decision.RedirectURL
			back, err := url.Parse(target)
			if err != nil || !strings.HasPrefix(target, callback+"?") || back.Query().Get("state") != state {
				t.Fatalf("state 应原样回到程序 (%v)", err)
			}

			status, access, refresh := a.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {program}, "code": {back.Query().Get("code")},
				"code_verifier": {verifier}, "redirect_uri": {callback}, "resource": {a.srv.URL + "/mcp"}})
			if status != http.StatusOK {
				t.Fatalf("兑换: %d", status)
			}
			if caller, err := a.access.Authenticate(ctx, access); err != nil || caller.UserID != a.user || !caller.HasScope("read") {
				t.Fatalf("核对: %+v (%v)", caller, err)
			}
			status, renewed, _ := a.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {program}, "refresh_token": {refresh}, "resource": {a.srv.URL + "/mcp"}})
			if status != http.StatusOK {
				t.Fatalf("续期: %d", status)
			}
			if list, err := a.access.Connections(ctx, a.user); err != nil || len(list) != 1 || list[0].Program.ClaimedName != "Claude" || list[0].LastUsedAt.IsZero() {
				t.Fatalf("已连接的程序: %+v (%v)", list, err)
			}
			if err := a.access.Disconnect(ctx, a.user, program); err != nil {
				t.Fatal(err)
			}
			for i, token := range []string{access, renewed} {
				if _, err := a.access.Authenticate(ctx, token); !errors.Is(err, mcpaccess.ErrInvalidToken) {
					t.Errorf("断开之后第 %d 张: %v", i+1, err)
				}
			}
			if err := a.access.EraseUser(ctx, a.user); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(t.Output(), "允许页的地址", len(confirm), "字节")
		})
	}
}
