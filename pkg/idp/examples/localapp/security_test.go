package localapp_test

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/localapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 跨站的非安全请求被拒 (浏览器带的 Sec-Fetch-Site / Origin); 同站的照常处理。
func TestLocalApp_跨站请求被拒(t *testing.T) {
	ta := newTestApp(t)
	body := map[string]string{"identifier": "root", "password": "wrong passphrase"}
	for name, set := range map[string]func(h http.Header){
		"Sec-Fetch-Site": func(h http.Header) { h.Set("Sec-Fetch-Site", "cross-site") },
		"Origin":         func(h http.Header) { h.Set("Origin", "https://attacker.example") },
	} {
		c := ta.newClient()
		set(c.header)
		if r := c.post("/signin", body); r.Status != http.StatusForbidden {
			t.Fatalf("%s: 跨站的登录应被拒, 得到 %d %s", name, r.Status, r.Raw)
		}
	}
	c := ta.newClient()
	c.header.Set("Sec-Fetch-Site", "same-origin")
	c.post("/signin", body).want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))
}

// refresh cookie 的属性: HttpOnly、SameSite=Strict、Path 只到 /session/ (别的接口收不到它)。
func TestLocalApp_refresh的cookie(t *testing.T) {
	ta := newTestApp(t)
	c := ta.newClient()
	mark := ta.box.Mark()
	c.post("/register/start", map[string]string{"username": "alice", "email": "alice@example.com"}).want(t, http.StatusAccepted, "")
	code := ta.mailTo(mark, "alice@example.com", purpose("register")).Code
	r := c.post("/register/complete", map[string]string{"username": "alice", "email": "alice@example.com", "code": code, "password": "alice's long passphrase"}).done(t)
	cookies := (&http.Response{Header: r.Header}).Cookies()
	if len(cookies) != 2 || cookies[0].Name != "app_device" {
		t.Fatalf("应只种设备凭据与 refresh 两个 cookie: %v", r.Header.Values("Set-Cookie"))
	}
	ck := cookies[1]
	if ck.Name != "app_refresh" || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/session/" || ck.Secure {
		t.Fatalf("refresh cookie 的属性 (http 的测试地址上不带 Secure): %+v", ck)
	}
}

// 来源只信配置的可信代理: 没配时请求自己带的 X-Real-IP 不算数 (换着写也还是同一个来源, 到门槛就被限);
// 配了 (对端在可信网段里) 才按代理写的地址分来源。
func TestLocalApp_来源只信可信代理(t *testing.T) {
	spray := func(ta *testApp, forwarded func(i int) string) localaccount.Code {
		limit := localaccount.DefaultThrottleRules().SourceThreshold
		for i := range limit + 1 {
			c := ta.newClient()
			c.header.Set("X-Real-IP", forwarded(i))
			r := c.post("/signin", map[string]string{"identifier": fmt.Sprintf("nobody%d", i), "password": "wrong passphrase"})
			if r.Error != string(localaccount.CodeInvalidCredentials) {
				return localaccount.Code(r.Error)
			}
		}
		return localaccount.CodeInvalidCredentials
	}
	untrusted := newTestApp(t)
	if got := spray(untrusted, func(i int) string { return fmt.Sprintf("203.0.113.%d", i%250+1) }); got != localaccount.CodeThrottled {
		t.Fatalf("没配可信代理时自带的转发头不该换来新的来源, 应被来源维度限住: %s", got)
	}

	trusted := newTestApp(t, func(c *localapp.Config) {
		c.Source = localapp.SourcePolicy{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, Header: "X-Real-IP"}
	})
	if got := spray(trusted, func(int) string { return "203.0.113.9" }); got != localaccount.CodeThrottled {
		t.Fatalf("同一个来源到门槛应被限: %s", got)
	}
	c := trusted.newClient()
	c.header.Set("X-Real-IP", "203.0.113.10")
	c.post("/signin", map[string]string{"identifier": "root", "password": "wrong passphrase"}).
		want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))
}

// 应用的用户表守 IdentifierStore 的约定 (没验证过的邮箱不拿来找人、撞唯一约束报成库认得的码……): 跑一遍契约。
func TestUsers_标识存储过契约(t *testing.T) {
	localaccounttest.RunIdentifierStore(t, func(t *testing.T) localaccounttest.IdentifierFixture {
		db := dbtest.SQLite(t)
		if err := sqlitedb.Migrate(context.Background(), db, localapp.Migrations()); err != nil {
			t.Fatal(err)
		}
		users := localapp.NewUsers(db, time.Now)
		return localaccounttest.IdentifierFixture{Store: users, Seed: func(ctx context.Context, username, email string, verified bool) (account.UserID, error) {
			return users.CreateLocalUser(ctx, localaccount.NewLocalUser{Username: username, Email: email, EmailVerified: verified})
		}}
	})
}

// 可信代理是「追加」型、攻击方自己带了一个头 (拼成「x, 真实地址」, 解析不了): 来源维度照样生效 (按代理的地址计),
// 不会因为来源认不出而被跳过。
func TestSource_可信代理的头格式不对时来源维度照样生效(t *testing.T) {
	ta := newTestApp(t, func(c *localapp.Config) {
		c.Source = localapp.SourcePolicy{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, Header: "X-Real-IP"}
	})
	limit := localaccount.DefaultThrottleRules().SourceThreshold
	var got string
	for i := range limit + 1 {
		c := ta.newClient()
		c.header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d, 198.51.100.7", i%250+1))
		got = c.post("/signin", map[string]string{"identifier": fmt.Sprintf("nobody%d", i), "password": "wrong passphrase"}).Error
		if got != string(localaccount.CodeInvalidCredentials) {
			break
		}
	}
	if got != string(localaccount.CodeThrottled) {
		t.Fatalf("头格式不对的请求换着写也该是同一个来源、到门槛被限: %s", got)
	}
}
