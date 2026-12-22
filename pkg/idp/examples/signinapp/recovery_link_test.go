package signinapp_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

const alicePassword = "alice's long passphrase"

func (ta *testApp) lock() {
	ta.t.Helper()
	for range localaccount.DefaultThrottleRules().Threshold + 1 {
		ta.newBrowser().passwordSignIn("alice", "wrong passphrase")
	}
	ta.newBrowser().passwordSignIn("alice", alicePassword).want(ta.t, http.StatusTooManyRequests)
}

// 别人连续输错之后: 登录过的浏览器 (登出过也算) 照样登得进。
func TestSignInApp_登录过的浏览器不被别人锁住(t *testing.T) {
	ta := newTestApp(t)
	b := ta.register("alice", "alice@example.com", alicePassword)
	b.post("/signout", nil).want(t, http.StatusSeeOther)
	ta.lock()
	b.passwordSignIn("alice", alicePassword).want(t, http.StatusSeeOther)
	if b.signedInAs() == "" {
		t.Error("没有登录")
	}
}

// 信里的链接: 打开几次都只是显示表单 (邮箱的安全扫描会预先打开); 随机串不留在地址里; 提交之后才用掉。
func TestSignInApp_凭链接找回(t *testing.T) {
	ta := newTestApp(t)
	ta.register("alice", "alice@example.com", alicePassword)
	ta.lock()
	b := ta.newBrowser()
	mark := ta.box.mark()
	b.post("/recovery/start", url.Values{"address": {"alice@example.com"}}).want(t, http.StatusOK)
	link := ta.mailTo(mark, "alice@example.com", messages.PurposeRecoverPassword).Link
	path, ok := strings.CutPrefix(link, ta.srv.URL)
	if !ok {
		t.Fatalf("信里没有指向本站的链接: %q", link)
	}
	_, token, _ := strings.Cut(link, "token=")
	for _, visitor := range []*browser{ta.newBrowser(), ta.newBrowser(), b, b} {
		opened := visitor.get(path).want(t, http.StatusSeeOther)
		if token == "" || strings.Contains(opened.Location+opened.Body, token) {
			t.Fatalf("跳转之后地址里还有随机串: %q", opened.Location)
		}
		form := visitor.get(opened.Location).want(t, http.StatusOK)
		if !strings.Contains(form.Body, `name="new_password"`) || strings.Contains(form.Body, token) {
			t.Fatalf("应显示填新口令的表单, 页面里不带随机串: %s", form.Body)
		}
	}
	submit := func(password string) page {
		return b.post("/recovery/link/new", url.Values{"new_password": {password}})
	}
	submit("short").want(t, http.StatusUnprocessableEntity)
	submit("a brand new passphrase").want(t, http.StatusSeeOther)
	if b.signedInAs() == "" {
		t.Error("设完应当已登录")
	}
	submit("yet another passphrase").want(t, http.StatusBadRequest) // cookie 已清, 链接也用过了
	late := ta.newBrowser()
	late.get(path).want(t, http.StatusSeeOther)
	late.post("/recovery/link/new", url.Values{"new_password": {"yet another passphrase"}}).want(t, http.StatusBadRequest)
}
