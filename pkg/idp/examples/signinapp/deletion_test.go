package signinapp_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/sociallogin"

	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
)

// 两种账号各走各的入口注销; 一种账号的编号交给另一个入口的注销时拒绝, 什么都不动。

// rowsOf 这个编号在应用的表与本地注册入口的表里还有几行 (用户、上游身份、登录记录、口令、码)。
func (ta *testApp) rowsOf(id account.UserID) int {
	ta.t.Helper()
	return ta.count(`SELECT (SELECT COUNT(*) FROM app_users WHERE id = ?) + (SELECT COUNT(*) FROM app_social_identities WHERE user_id = ?)
		+ (SELECT COUNT(*) FROM app_sign_in_log WHERE user_id = ?) + (SELECT COUNT(*) FROM idp_local_passwords WHERE user_id = ?)
		+ (SELECT COUNT(*) FROM idp_local_codes WHERE subject = ?)`, string(id), string(id), string(id), string(id), string(id))
}

// 本地账号: 确认页写明删的是哪个账号; 删完应用的表、口令都清掉, 会话结束, 口令登录不了。
func TestSignInApp_本地账号注销(t *testing.T) {
	ta := newTestApp(t)
	b := ta.register("hank", "hank@example.com", "hank's long passphrase")
	id := ta.userIDByEmail(signinapp.KindLocal, "hank@example.com")
	confirm := b.get("/account/delete").want(t, http.StatusOK)
	if !strings.Contains(confirm.Body, "hank") || !strings.Contains(confirm.Body, "用口令登录的账号") {
		t.Fatalf("确认页没写明删的是哪个账号: %s", confirm.Body)
	}
	b.post("/account/delete", nil).want(t, http.StatusOK)
	if n := ta.rowsOf(id); n != 0 {
		t.Fatalf("注销之后还留着 %d 行", n)
	}
	if got := b.signedInAs(); got != "" {
		t.Fatalf("注销之后会话还在: %q", got)
	}
	ta.newBrowser().passwordSignIn("hank", "hank's long passphrase").want(t, http.StatusUnauthorized)
	if e := ta.ev.find(audit.AccountDeleted); len(e) != 1 || e[0].UserID != id {
		t.Fatalf("注销完成的事件 %+v", e)
	}
}

// 第三方账号: 刚登录过就能删; 删完账号、上游身份、登录记录都清掉。之后用同一个上游身份登录是新建一个账号。
func TestSignInApp_第三方账号注销(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("iris-")
	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	confirm := b.get("/account/delete").want(t, http.StatusOK)
	if !strings.Contains(confirm.Body, user.Email) || !strings.Contains(confirm.Body, "用 fake 登录的账号") {
		t.Fatalf("确认页没写明删的是哪个账号: %s", confirm.Body)
	}
	b.post("/account/delete", nil).want(t, http.StatusOK)
	if n := ta.rowsOf(id); n != 0 {
		t.Fatalf("注销之后还留着 %d 行", n)
	}
	if got := b.signedInAs(); got != "" {
		t.Fatalf("注销之后会话还在: %q", got)
	}

	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	again := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	if again == "" || again == id {
		t.Fatalf("注销之后再登录: 账号 %q, 期望新建一个 (原来的是 %q)", again, id)
	}
}

// 第三方账号登录太久之前: 不删, 页面让用户再点一次那个上游的按钮 (回来还是确认页)。
func TestSignInApp_第三方账号注销要刚登录过(t *testing.T) {
	ta := newTestApp(t, func(c *signinapp.Config) { c.SocialDeleteReauthWindow = time.Nanosecond })
	user := newUpstreamUser("jack-")
	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)

	again := b.post("/account/delete", nil).want(t, http.StatusUnauthorized)
	if !strings.Contains(again.Body, "/auth/federation/fake/start?next=%2Faccount%2Fdelete") {
		t.Fatalf("页面应给出再登录一次的按钮 (回到确认页): %s", again.Body)
	}
	if ta.count(`SELECT COUNT(*) FROM app_users WHERE id = ? AND state = 'active'`, string(id)) != 1 || b.signedInAs() == "" {
		t.Fatal("登录太久之前却动了账号或会话")
	}
}

// 本地账号的编号交给第三方登录入口的注销 (自助与管理员两条): 第三方账号的适配层在停用那一步拒绝, 什么都不动 ——
// 本地账号还能用口令登录, 它的登录记录还在, 应用删业务数据的那一步没跑。
func TestSignInApp_本地账号的编号交给第三方注销被拒(t *testing.T) {
	ta := newTestApp(t)
	ctx := context.Background()
	ta.register("kate", "kate@example.com", "kate's long passphrase")
	id := ta.userIDByEmail(signinapp.KindLocal, "kate@example.com")
	before := ta.rowsOf(id)
	var after atomic.Int32
	hooks := account.DeleteHooks{After: func(context.Context, account.UserID) error { after.Add(1); return nil }}
	social := ta.app.SocialLogin()

	_, selfErr := social.DeleteAccount(ctx, sociallogin.SignedIn{UserID: id, At: time.Now()}, hooks)
	_, adminErr := social.AdminDeleteAccount(ctx, id, hooks)
	for name, err := range map[string]error{"自助": selfErr, "管理员": adminErr} {
		var de *account.DeletionError
		if !errors.Is(err, signinapp.ErrWrongAccountKind) || !errors.As(err, &de) || de.Step != account.DeletionDisable {
			t.Fatalf("%s: %v, 期望在停用那一步以 ErrWrongAccountKind 失败", name, err)
		}
	}
	if after.Load() != 0 {
		t.Fatal("被拒的注销跑了应用删业务数据的那一步")
	}
	if n := ta.rowsOf(id); n != before || ta.count(`SELECT COUNT(*) FROM app_users WHERE id = ? AND state = 'active'`, string(id)) != 1 {
		t.Fatalf("被拒的注销动了本地账号: 行数 %d → %d", before, n)
	}
	b := ta.newBrowser()
	b.passwordSignIn("kate", "kate's long passphrase").want(t, http.StatusSeeOther)
	if got := b.signedInAs(); got != "kate" {
		t.Fatalf("本地账号登录不了了: %q", got)
	}
}

// 反过来: 第三方账号的编号交给本地注册入口的注销 (管理员删人), 同样在停用那一步拒绝, 第三方账号照常登录。
func TestSignInApp_第三方账号的编号交给本地注销被拒(t *testing.T) {
	ta := newTestApp(t)
	user := newUpstreamUser("liam-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	before := ta.rowsOf(id)

	_, err := ta.app.LocalAccounts().Admin.DeleteAccount(context.Background(), id, account.DeleteHooks{})
	var de *account.DeletionError
	if !errors.Is(err, signinapp.ErrWrongAccountKind) || !errors.As(err, &de) || de.Step != account.DeletionDisable {
		t.Fatalf("%v, 期望在停用那一步以 ErrWrongAccountKind 失败", err)
	}
	if n := ta.rowsOf(id); n != before {
		t.Fatalf("被拒的注销动了第三方账号: 行数 %d → %d", before, n)
	}
	b := ta.newBrowser()
	b.socialSignIn(user).want(t, http.StatusSeeOther)
	if got := b.signedInAs(); got != user.Name {
		t.Fatalf("第三方账号登录不了了: %q", got)
	}
}

// 删用户成功、应用删业务数据失败之后: 账号已读不到, 再调一次 (适配层把「不存在」当作已停用) 走完剩下的。
func TestSignInApp_删用户之后中途失败能重跑(t *testing.T) {
	ta := newTestApp(t)
	ctx := context.Background()
	user := newUpstreamUser("mona-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	id := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	social := ta.app.SocialLogin()

	var calls atomic.Int32
	flaky := account.DeleteHooks{After: func(context.Context, account.UserID) error {
		if calls.Add(1) == 1 {
			return errors.New("业务数据暂时删不了")
		}
		return nil
	}}
	_, err := social.AdminDeleteAccount(ctx, id, flaky)
	var de *account.DeletionError
	if !errors.As(err, &de) || de.Step != account.DeletionAfter {
		t.Fatalf("第一次: %v, 期望在 After 那一步失败", err)
	}
	if ta.count(`SELECT COUNT(*) FROM app_users WHERE id = ?`, string(id)) != 0 {
		t.Fatal("第一次: 用户行应已删掉")
	}
	if _, err := social.AdminDeleteAccount(ctx, id, flaky); err != nil {
		t.Fatalf("重跑: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("After 跑了 %d 次, 期望 2", calls.Load())
	}
	// 应用自己的删人入口 (按种类分派) 对已经删掉的账号也能重跑: 清掉剩下的业务数据
	if err := ta.app.Users().LogSignIn(ctx, id, signinapp.KindSocial, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ta.app.AdminDeleteAccount(ctx, id); err != nil || ta.rowsOf(id) != 0 {
		t.Fatalf("应用的删人入口重跑: %v, 还留着 %d 行", err, ta.rowsOf(id))
	}
}

// 应用的删人入口按种类交给对应的入口: 两种都删得干净, 事件都带操作者。
func TestSignInApp_管理员按种类删人(t *testing.T) {
	ta := newTestApp(t)
	ctx := audit.WithActor(context.Background(), "admin-1")
	user := newUpstreamUser("nina-")
	ta.newBrowser().socialSignIn(user).want(t, http.StatusSeeOther)
	social := ta.userIDByEmail(signinapp.KindSocial, user.Email)
	ta.register("nina", user.Email, "nina's long passphrase")
	local := ta.userIDByEmail(signinapp.KindLocal, user.Email)

	for _, id := range []account.UserID{social, local} {
		if err := ta.app.AdminDeleteAccount(ctx, id); err != nil {
			t.Fatalf("删 %s: %v", id, err)
		}
		if n := ta.rowsOf(id); n != 0 {
			t.Fatalf("删 %s 之后还留着 %d 行", id, n)
		}
	}
	deleted := ta.ev.find(audit.AccountDeleted)
	if len(deleted) != 2 || deleted[0].UserID != social || deleted[1].UserID != local {
		t.Fatalf("删掉的事件 %+v, 期望先 %s 后 %s", deleted, social, local)
	}
	for _, e := range deleted {
		if e.Actor != "admin-1" {
			t.Errorf("删 %s 的事件里操作者 %q, 期望 admin-1", e.UserID, e.Actor)
		}
	}
}
