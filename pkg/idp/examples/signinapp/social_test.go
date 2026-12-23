package signinapp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
)

// 登录页上两个入口并排: 上游的按钮 (链到第三方登录入口的出发端点) 与口令表单。
func TestSignInApp_登录页两个入口并排(t *testing.T) {
	ta := newTestApp(t)
	login := ta.newBrowser().get("/login?next=/account/delete").want(t, http.StatusOK)
	m := buttonRE.FindStringSubmatch(login.Body)
	if m == nil || !strings.Contains(m[1], "next=%2Faccount%2Fdelete") {
		t.Fatalf("按钮应链到出发端点并带上 next, 得到 %q", m)
	}
	for _, want := range []string{`action="/login/password"`, `name="identifier"`, `name="password"`, `href="/register"`, `href="/recovery"`} {
		if !strings.Contains(login.Body, want) {
			t.Errorf("登录页上没有 %s", want)
		}
	}
	// 外站的 next 不进按钮, 也不进表单
	evil := ta.newBrowser().get("/login?next=https://evil.example.com/").want(t, http.StatusOK)
	if strings.Contains(evil.Body, "evil.example.com") {
		t.Errorf("外站的 next 进了登录页: %s", evil.Body)
	}
}

// 按钮 → 假上游 → 回调: 第一次自动建号 (第三方账号), 第二次登录不建号、进的是同一个账号。
func TestSignInApp_第三方登录_第一次建号第二次不建(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("alice-")

	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	if got := b.signedInAs(); got != user.Name {
		t.Fatalf("登录之后首页显示 %q, 期望 %q", got, user.Name)
	}
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	if id == "" {
		t.Fatal("没有建出第三方账号")
	}

	again := ta.newBrowser()
	again.socialSignIn(user).want(t, http.StatusSeeOther)
	if got := again.signedInAs(); got != user.Name {
		t.Fatalf("第二次登录之后首页显示 %q", got)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users`); n != 1 {
		t.Fatalf("两次登录之后有 %d 个账号, 期望 1", n)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_social_identities WHERE user_id = ?`, string(id)); n != 1 {
		t.Fatalf("第三方账号有 %d 个上游身份, 期望 1", n)
	}
	if n, err := ta.app.Users().SignInCount(context.Background(), id); err != nil || n != 2 {
		t.Fatalf("登录记录 (%d, %v), 期望 2 条", n, err)
	}
	signedIn := ta.ev.find(audit.UpstreamSignedIn)
	if len(signedIn) != 2 || !signedIn[0].Created || signedIn[1].Created {
		t.Fatalf("登录事件的「新建了账号」应先 true 后 false, 得到 %+v", signedIn)
	}
	// 第三方账号没有口令: 用它的邮箱口令登录, 与不存在的账号同一个回答
	ta.newBrowser().passwordSignIn(user.Email, "any passphrase at all").want(t, http.StatusUnauthorized)
}

// 第三方账号没有用户名: 首页显示上游给的名字, 上游没给名字时显示邮箱, 两样都没给时是一句说明。
func TestSignInApp_第三方账号没有用户名_显示名字或邮箱(t *testing.T) {
	ta := newTestApp(t)
	named, unnamed, bare := newUpstreamUser("nora-"), newUpstreamUser("omar-"), newUpstreamUser("pete-")
	unnamed.Name = ""
	bare.Name, bare.Email = "", ""
	for _, tc := range []struct {
		user conformance.TestUser
		want string
	}{{named, named.Name}, {unnamed, unnamed.Email}, {bare, "没有名字的账号"}} {
		b := ta.newBrowser()
		b.socialSignIn(tc.user).want(t, http.StatusSeeOther)
		if got := b.signedInAs(); got != tc.want {
			t.Errorf("上游给的名字 %q、邮箱 %q: 首页显示 %q, 期望 %q", tc.user.Name, tc.user.Email, got, tc.want)
		}
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users WHERE kind = 'social'`); n != 3 {
		t.Fatalf("有 %d 个第三方账号, 期望 3", n)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users WHERE kind = 'social' AND username IS NOT NULL`); n != 0 {
		t.Fatalf("有 %d 个第三方账号带着用户名, 期望 0", n)
	}
}

// 准入不放行: 这次登录以 not_admitted 失败, 什么都不建, 也没有会话。
func TestSignInApp_第三方登录_准入不放行什么都不建(t *testing.T) {
	ta := newTestApp(t)
	b := ta.newBrowser()
	failed := b.socialSignIn(newUpstreamUser(blockedPrefix)).want(t, http.StatusForbidden)
	if !strings.Contains(failed.Body, "not_admitted") {
		t.Fatalf("失败页应说明原因 not_admitted: %s", failed.Body)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users`) + ta.count(`SELECT COUNT(*) FROM app_social_identities`); n != 0 {
		t.Fatalf("准入不放行却建了 %d 行", n)
	}
	if got := b.signedInAs(); got != "" {
		t.Fatalf("准入不放行却登录了: %q", got)
	}
}

// 先建、再审 (Config.SocialNeedsApproval): 第一次登录建好账号 (待审批) 但不给会话; 批准之前再登录 —— 这次不是新建的 ——
// 照样不给; 批准之后给。看的是应用自己记的审批状态, 不是「这次新建了账号」。
func TestSignInApp_先建再审_批准之前没有会话(t *testing.T) {
	ta := newTestApp(t, func(c *signinapp.Config) { c.SocialNeedsApproval = true })
	user := newUpstreamUser("ruth-")
	for _, attempt := range []string{"第一次登录 (新建)", "第二次登录 (不是新建)"} {
		b := ta.newBrowser()
		b.socialSignIn(user).want(t, http.StatusForbidden)
		if got := b.signedInAs(); got != "" {
			t.Fatalf("%s: 还没批准就登录了 %q", attempt, got)
		}
	}
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	if n, err := ta.app.Users().SignInCount(context.Background(), id); id == "" || err != nil || n != 0 {
		t.Fatalf("账号 %q 批准之前的登录记录 (%d, %v), 期望账号已建、0 条", id, n, err)
	}
	if err := ta.app.Users().ApproveSocial(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	if got := b.signedInAs(); got != user.Name {
		t.Fatalf("批准之后登录进了 %q, 期望 %q", got, user.Name)
	}
}

// 先建、再审: 同一个新的上游身份在两个浏览器里同时回来, 只有一个报告「新建了账号」, 另一个复用它建好的账号 —— 两个都不给会话。
func TestSignInApp_先建再审_并发首登都没有会话(t *testing.T) {
	ta := newTestApp(t, func(c *signinapp.Config) { c.SocialNeedsApproval = true })
	user := newUpstreamUser("saul-")
	browsers := []*browser{ta.newBrowser(), ta.newBrowser()}
	statuses := make(chan int, len(browsers))
	callbacks := make([]string, len(browsers))
	for i, b := range browsers {
		callbacks[i] = b.socialCallback(user)
	}
	for i, b := range browsers {
		go func() {
			resp, err := b.client.Get(callbacks[i])
			if err != nil {
				statuses <- 0
				return
			}
			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	for range browsers {
		if got := <-statuses; got != http.StatusForbidden {
			t.Errorf("回调得到 %d, 期望 403 (待审批)", got)
		}
	}
	for _, b := range browsers {
		if got := b.signedInAs(); got != "" {
			t.Errorf("还没批准就登录了 %q", got)
		}
	}
	signedIn := ta.ev.find(audit.UpstreamSignedIn)
	if len(signedIn) != 2 || signedIn[0].Created == signedIn[1].Created {
		t.Fatalf("两次登录里应恰有一次报告新建了账号, 得到 %+v", signedIn)
	}
}

// 停用: 已有的会话在下一次请求时失效; 再登录以 banned 失败。
func TestSignInApp_第三方登录_停用的账号进不来(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("carol-")
	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)

	if err := ta.app.Users().Suspend(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if got := b.signedInAs(); got != "" {
		t.Fatalf("停用之后会话照样有效: %q", got)
	}
	failed := ta.newBrowser().socialSignIn(user).want(t, http.StatusForbidden)
	if !strings.Contains(failed.Body, "banned") {
		t.Fatalf("失败页应说明原因 banned: %s", failed.Body)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users`); n != 1 {
		t.Fatalf("停用的账号再登录之后有 %d 个账号, 期望仍是 1 (不另建)", n)
	}
}
