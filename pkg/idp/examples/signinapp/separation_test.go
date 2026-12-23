package signinapp_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
)

// 两种账号不互通: 同一个邮箱在两边各有一个账号; 本地注册入口看不见第三方账号, 所以给它设不上口令。

// 第三方账号用着的邮箱照样能注册本地账号: 另建一个 (不并进第三方账号); 之后口令登录进本地那个, 第三方登录进第三方那个。
func TestSignInApp_同邮箱的本地注册另建一个账号(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("dora-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	social := ta.userIDByEmail(signinapp.KindSocial, user.Email)

	local := ta.register("dora", user.Email, "dora's long passphrase")
	if got := local.signedInAs(); got != "dora" {
		t.Fatalf("注册之后首页显示 %q, 期望本地账号 dora", got)
	}
	localID := ta.userIDByEmail(signinapp.KindLocal, user.Email)
	if localID == "" || localID == social {
		t.Fatalf("本地账号 %q、第三方账号 %q: 应是两个不同的账号", localID, social)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users WHERE email = ?`, user.Email); n != 2 {
		t.Fatalf("同一个邮箱有 %d 个账号, 期望 2", n)
	}

	byEmail := ta.newBrowser()
	byEmail.passwordSignIn(user.Email, "dora's long passphrase").want(t, http.StatusSeeOther)
	if got := byEmail.signedInAs(); got != "dora" {
		t.Fatalf("按邮箱口令登录进了 %q, 期望本地账号 dora", got)
	}
	again := ta.newBrowser()
	again.socialSignIn(user).want(t, http.StatusSeeOther)
	if got := again.signedInAs(); got != user.Name {
		t.Fatalf("第三方登录进了 %q, 期望第三方账号 %q", got, user.Name)
	}
	if n := ta.count(`SELECT COUNT(*) FROM app_users`); n != 2 {
		t.Fatalf("有 %d 个账号, 期望 2", n)
	}
}

// 第三方账号的邮箱前缀与某个本地用户名相同: 谁先来都互不影响 —— 第三方账号不起用户名, 本地用户名照样能注册,
// 用这个用户名登录进的是本地账号, 两边页面上显示的名字不同。
func TestSignInApp_第三方邮箱前缀与本地用户名相同互不影响(t *testing.T) {
	for _, socialFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "第三方先来", false: "本地先来"}[socialFirst], func(t *testing.T) {
			ta := newTestApp(t)
			user := newUpstreamUser("ivy-")
			user.Email, user.Name = "ivy@upstream.example.test", ""
			social := ta.newBrowser()
			if socialFirst {
				social.socialSignIn(user).want(t, http.StatusSeeOther)
			}
			ta.register("ivy", "ivy@example.com", "ivy's long passphrase")
			if !socialFirst {
				social.socialSignIn(user).want(t, http.StatusSeeOther)
			}
			if got := social.signedInAs(); got != user.Email {
				t.Fatalf("第三方账号的首页显示 %q, 期望邮箱 %q", got, user.Email)
			}
			b := ta.newBrowser()
			b.passwordSignIn("ivy", "ivy's long passphrase").want(t, http.StatusSeeOther)
			if got := b.signedInAs(); got != "ivy" {
				t.Fatalf("用本地用户名登录进了 %q, 期望本地账号 ivy", got)
			}
			if n := ta.count(`SELECT COUNT(*) FROM app_users WHERE username = 'ivy' AND kind = 'local'`); n != 1 {
				t.Fatalf("本地账号 ivy 有 %d 个, 期望 1", n)
			}
			if n := ta.count(`SELECT COUNT(*) FROM app_users WHERE kind = 'social' AND username IS NOT NULL`); n != 0 {
				t.Fatalf("第三方账号带着用户名 (%d 个)", n)
			}
		})
	}
}

// 管理员给第三方账号发设定码: user_not_found (本地注册入口读不到它)。对照: 给本地账号发得出。
func TestSignInApp_第三方账号拿不到设定码(t *testing.T) {
	ta := newTestApp(t)
	ctx := context.Background()
	user := newUpstreamUser("erin-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	social := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	admin := ta.app.LocalAccounts().Admin

	for _, reason := range []localaccount.SetupReason{localaccount.SetupInvite, localaccount.SetupReset} {
		_, err := admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: social, Reason: reason, Delivery: localaccount.SetupReturn})
		if !errors.Is(err, localaccount.CodeUserNotFound) {
			t.Fatalf("给第三方账号发设定码 (%s): %v, 期望 user_not_found", reason, err)
		}
	}
	if n := ta.count(`SELECT COUNT(*) FROM idp_local_codes WHERE subject = ?`, string(social)); n != 0 {
		t.Fatalf("第三方账号名下有 %d 个码", n)
	}

	ta.register("erin", "erin@example.com", "erin's long passphrase")
	local := ta.userIDByEmail(signinapp.KindLocal, "erin@example.com")
	code, err := admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: local, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn})
	if err != nil || code.Code == "" {
		t.Fatalf("对照: 给本地账号发设定码 (%+v, %v)", code, err)
	}
}

// 用第三方账号的邮箱找回: 对外同样成功, 什么都不发、不签码。对照: 本地账号的邮箱收得到。
func TestSignInApp_第三方账号的邮箱找回不发信(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("fay-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	social := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	ta.register("fay", "fay@example.com", "fay's long passphrase")

	mark := ta.box.mark()
	b := ta.newBrowser()
	b.post("/recovery/start", url.Values{"address": {user.Email}}).want(t, http.StatusOK)
	b.post("/recovery/start", url.Values{"address": {"fay@example.com"}}).want(t, http.StatusOK)
	// 对照的信到了: 投递是在请求之外的, 先发起的那一次也早该做完了; 再等一会儿确认没有发给第三方账号的
	ta.mailTo(mark, "fay@example.com", messages.PurposeRecoverPassword)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if m, err := ta.box.waitFor(ctx, mark, func(m messages.Message) bool { return m.To == user.Email }); err == nil {
		t.Fatalf("第三方账号的邮箱收到了找回的信: %+v", m.Purpose)
	}
	if n := ta.count(`SELECT COUNT(*) FROM idp_local_codes WHERE subject = ?`, string(social)); n != 0 {
		t.Fatalf("第三方账号名下有 %d 个码", n)
	}
	if n := ta.count(`SELECT COUNT(*) FROM idp_local_passwords WHERE user_id = ?`, string(social)); n != 0 {
		t.Fatal("第三方账号有了口令")
	}
}

// 口令登录挡跨站提交: 浏览器标明跨站 (Sec-Fetch-Site)、或来源 (Origin) 是别的站点 → 403, 不登录。
// 对照: 同站的提交登录成功。
func TestSignInApp_口令登录挡跨站提交(t *testing.T) {
	ta := newTestApp(t)
	ta.register("gail", "gail@example.com", "gail's long passphrase")

	for _, header := range [][]string{
		{"Sec-Fetch-Site", "cross-site"},
		{"Origin", "https://evil.example.com"},
	} {
		b := ta.newBrowser()
		b.passwordSignIn("gail", "gail's long passphrase", header...).want(t, http.StatusForbidden)
		if got := b.signedInAs(); got != "" {
			t.Fatalf("%s: %s 的提交登录了 %q", header[0], header[1], got)
		}
	}
	b := ta.newBrowser()
	b.passwordSignIn("gail", "gail's long passphrase", "Sec-Fetch-Site", "same-origin").want(t, http.StatusSeeOther)
	if got := b.signedInAs(); got != "gail" {
		t.Fatalf("对照: 同站的提交应登录成功, 得到 %q", got)
	}
}

// 口令登录之后回到哪里只认本站路径: 外站的 next 被丢掉 (回首页)。对照: 本站路径照常回去。
func TestSignInApp_口令登录的next只认本站路径(t *testing.T) {
	ta := newTestApp(t)
	ta.register("hugo", "hugo@example.com", "hugo's long passphrase")
	for next, want := range map[string]string{
		"https://evil.example.com/": "/",
		"//evil.example.com/":       "/",
		"/account/delete":           "/account/delete",
	} {
		got := ta.newBrowser().post("/login/password", url.Values{
			"identifier": {"hugo"}, "password": {"hugo's long passphrase"}, "next": {next},
		}).want(t, http.StatusSeeOther)
		if got.Location != want {
			t.Errorf("next=%q: 登录之后去了 %q, 期望 %q", next, got.Location, want)
		}
	}
}
