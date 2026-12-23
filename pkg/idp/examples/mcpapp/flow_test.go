package mcpapp_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// 两种账号各走一遍: 从 401 开始, 到注销为止。
func TestFlow_从连接到注销(t *testing.T) {
	t.Run("本地账号", func(t *testing.T) {
		ta := newTestApp(t)
		b, id := ta.register("alice")
		b.post("/signout", nil).want(t, http.StatusSeeOther) // 从没登录开始
		runFlow(t, ta, b, id, "alice", "用口令登录的账号")
	})
	t.Run("第三方账号", func(t *testing.T) {
		ta := newTestApp(t)
		user := conformance.TestUser{Key: "carol", Email: "carol@example.test", Name: "Carol"}
		b := ta.newBrowser(withUpstream(user))
		b.signIn(b, "/login", "") // 先登录一次, 有了账号再登出
		id := ta.userID("social", user.Email)
		b.post("/signout", nil).want(t, http.StatusSeeOther)
		runFlow(t, ta, b, id, "Carol", "用 "+upstreamName+" 登录的账号")
	})
}

func runFlow(t *testing.T, ta *testApp, b *browser, id account.UserID, display, kind string) {
	p := ta.newProgram(b, webProgram, webCallback).mustConnect(ta)

	// 开发包一步步发现出来的: 401 → 资源的说明 → 授权服务器的说明 → (浏览器) → 换令牌 → 再调
	trips := p.take()
	var steps []string
	for _, s := range trips {
		steps = append(steps, fmt.Sprintf("%s=%d", s.path, s.status))
	}
	// 换令牌有两次: 开发包 (golang.org/x/oauth2) 先试 Basic 加空密码, 公开程序这样来要被拒, 它再改成只带 client_id
	want := []string{"/mcp=401", "/.well-known/oauth-protected-resource/mcp=200", "/.well-known/oauth-authorization-server=200",
		"/connect/token=401", "/connect/token=200", "/mcp=200"}
	if len(steps) < len(want) || !slices.Equal(steps[:len(want)], want) {
		t.Fatalf("发现与授权的顺序: %v", steps)
	}
	if first := trips[0]; first.status != http.StatusUnauthorized || strings.Contains(first.challenge, "error=") || !strings.Contains(first.challenge, `scope="read"`) {
		t.Errorf("第一次调用: %+v", first)
	}
	if len(b.prompts) != 1 {
		t.Fatalf("应问一次, 问了 %d 次", len(b.prompts))
	}
	page{status: 200, body: b.prompts[0]}.want(t, 200, "client.example.test 想用你的账号", display, kind, "读取你的便签", "它自称「Claude 助手」, 这个名字没有核实过")
	if strings.Contains(b.prompts[0], "替你写新的便签") || strings.Contains(b.prompts[0], "这台电脑") {
		t.Errorf("第一次只要读, 也不是回调到本机的: %s", b.prompts[0])
	}
	if got := p.mustCall("list_notes", nil); got != `{"notes":[]}` {
		t.Errorf("便签: %s", got)
	}

	// 权限不够: 403 → 再问一次 (列出已有的与新要的) → 接着做完
	p.take()
	if got := p.mustCall("add_note", map[string]any{"text": "买牛奶"}); got != `{"saved":true}` {
		t.Errorf("写便签: %s", got)
	}
	trips = p.take()
	if trips[0].status != http.StatusForbidden || !strings.Contains(trips[0].challenge, `error="insufficient_scope"`) || !strings.Contains(trips[0].challenge, `scope="read write"`) {
		t.Errorf("权限不够: %+v", trips[0])
	}
	if len(b.prompts) != 2 {
		t.Fatalf("补要时应再问一次, 共问了 %d 次", len(b.prompts))
	}
	page{status: 200, body: b.prompts[1]}.want(t, 200, "读取你的便签", "替你写新的便签")
	if got := p.mustCall("list_notes", nil); got != `{"notes":["买牛奶"]}` {
		t.Errorf("便签: %s", got)
	}

	// 已连接的程序: 看得到, 断开之后【下一次】调用就被拒
	token := p.token()
	if status, _ := ta.status(token, listCall); status != http.StatusOK {
		t.Fatalf("断开之前: %d", status)
	}
	b.get("/").want(t, http.StatusOK, `href="/account/programs"`)
	b.get("/account/programs").want(t, http.StatusOK, "client.example.test", "替你写新的便签", "最近使用")
	b.post("/account/programs/disconnect", url.Values{"program": {webProgram}}).want(t, http.StatusSeeOther)
	if status, challenge := ta.status(token, listCall); status != http.StatusUnauthorized || !strings.Contains(challenge, `error="invalid_token"`) {
		t.Errorf("断开之后: %d %s", status, challenge)
	}
	b.get("/account/programs").want(t, http.StatusOK, "没有程序连着这个账号")

	// 重新连接: 又要问。然后停用账号: 403, 没有质询 (开发包也不会去重新授权)
	p.mustCall("list_notes", nil)
	if len(b.prompts) != 3 || p.authorizations != 3 {
		t.Errorf("断开之后重新连接: 问了 %d 次, 授权 %d 次", len(b.prompts), p.authorizations)
	}
	token = p.token()
	if err := ta.app.SignIn().Users().Suspend(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if status, challenge := ta.status(token, listCall); status != http.StatusForbidden || challenge != "" {
		t.Errorf("停用之后: %d %q", status, challenge)
	}
	if _, _, err := p.call("list_notes", nil); err == nil || p.authorizations != 3 {
		t.Errorf("停用之后开发包: %v, 授权 %d 次", err, p.authorizations)
	}

	// 注销: 连接的记录与便签都删掉
	if err := ta.app.SignIn().AdminDeleteAccount(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{`SELECT COUNT(*) FROM app_users WHERE id = ?`, `SELECT COUNT(*) FROM app_notes WHERE user_id = ?`,
		`SELECT COUNT(*) FROM idp_mcp_refresh_tokens WHERE user_id = ?`, `SELECT COUNT(*) FROM idp_mcp_consents WHERE user_id = ?`} {
		if n := ta.count(query, string(id)); n != 0 {
			t.Errorf("注销之后还剩 %d 行: %s", n, query)
		}
	}
	if status, _ := ta.status(token, listCall); status != http.StatusUnauthorized {
		t.Errorf("注销之后: %d", status)
	}
}

// 口令换掉之后 (改口令、用验证码找回、用链接找回), 全部程序都断开; 别人的不受影响。
func TestPasswordReplaced_断开全部程序(t *testing.T) {
	const next = "another long password 2"
	for name, replace := range map[string]func(ta *testApp, b *browser) page{
		"改口令": func(_ *testApp, b *browser) page {
			return b.post("/account/password", url.Values{"current": {password}, "new_password": {next}})
		},
		"用验证码找回": func(ta *testApp, b *browser) page {
			address := url.Values{"address": {"alice@example.test"}}
			b.post("/recovery/start", address).want(ta.t, http.StatusOK)
			return b.post("/recovery/complete", url.Values{"address": {"alice@example.test"}, "code": {ta.mail.next(ta.t).Code}, "new_password": {next}})
		},
		"用链接找回": func(ta *testApp, b *browser) page {
			b.post("/recovery/start", url.Values{"address": {"alice@example.test"}}).want(ta.t, http.StatusOK)
			b.get(ta.mail.next(ta.t).Link).want(ta.t, http.StatusSeeOther)
			return b.post("/recovery/link/new", url.Values{"new_password": {next}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			ta := newTestApp(t)
			alice, _ := ta.register("alice")
			bob, _ := ta.register("bob")
			tokens := []string{ta.newProgram(alice, webProgram, webCallback).mustConnect(ta).token(), ta.newProgram(alice, cliProgram, cliCallback).mustConnect(ta).token()}
			bobs := ta.newProgram(bob, webProgram, webCallback).mustConnect(ta).token()

			// 没换成的不算
			alice.post("/account/password", url.Values{"current": {"wrong"}, "new_password": {next}}).want(t, http.StatusUnauthorized)
			if status, _ := ta.status(tokens[0], listCall); status != http.StatusOK {
				t.Fatalf("口令没换成, 程序却断开了: %d", status)
			}
			if p := replace(ta, alice); p.status != http.StatusOK && p.status != http.StatusSeeOther {
				t.Fatalf("换口令: %d %s", p.status, p.body)
			}
			for i, token := range tokens {
				if status, _ := ta.status(token, listCall); status != http.StatusUnauthorized {
					t.Errorf("第 %d 个程序还连着: %d", i+1, status)
				}
			}
			if status, _ := ta.status(bobs, listCall); status != http.StatusOK {
				t.Errorf("别人的程序也断了: %d", status)
			}
			alice.get("/account/programs").want(t, http.StatusOK, "没有程序连着这个账号")
		})
	}
}

// 断开没做完: 口令已经是新的了, 页面要说清楚还有事没做完。
func TestPasswordReplaced_没断干净要告诉用户(t *testing.T) {
	ta := newTestApp(t)
	alice, _ := ta.register("alice")
	ta.newProgram(alice, webProgram, webCallback).mustConnect(ta)
	if _, err := ta.db.Exec(`ALTER TABLE idp_mcp_consents RENAME TO moved_away`); err != nil {
		t.Fatal(err)
	}
	alice.post("/account/password", url.Values{"current": {password}, "new_password": {"another long password 2"}}).
		want(t, http.StatusInternalServerError, "还有事没做完", "已连接的程序")
}

// 访问令牌到期之后, 官方开发包的客户端自己续期接着调 (它续期不带 resource), 不用用户再点一次。
func TestFlow_开发包自己续期(t *testing.T) {
	ta := newTestApp(t)
	b, _ := ta.register("alice")
	p := ta.newProgram(b, webProgram, webCallback)
	p.expiring = true
	p.mustConnect(ta)
	before := p.token()
	p.take()
	for range 3 {
		p.mustCall("list_notes", nil)
	}
	renewed := 0
	for _, s := range p.take() {
		switch {
		case s.path == "/connect/token" && s.status == http.StatusOK:
			renewed++
		case s.path == "/mcp" && s.status != http.StatusOK:
			t.Errorf("调用被拒: %+v", s)
		}
	}
	if renewed == 0 || p.token() == before {
		t.Errorf("续了 %d 次", renewed)
	}
	if p.authorizations != 1 || len(b.prompts) != 1 {
		t.Errorf("授权了 %d 次, 问了用户 %d 次, 期望都是 1", p.authorizations, len(b.prompts))
	}
}
