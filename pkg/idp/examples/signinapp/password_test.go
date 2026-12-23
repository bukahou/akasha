package signinapp_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// 改口令: 要对得上现在的口令; 改完之后别的设备退出, 这一台还登录着; 旧口令不能用了。第三方账号没有口令可改。
func TestChangePassword(t *testing.T) {
	const old, next = "a long enough password 1", "another long password 2"
	ta := newTestApp(t)
	here := ta.register("alice", "alice@example.test", old)
	other := ta.newBrowser()
	other.passwordSignIn("alice", old).want(t, http.StatusSeeOther)

	here.post("/account/password", url.Values{"current": {"wrong"}, "new_password": {next}}).want(t, http.StatusUnauthorized)
	here.post("/account/password", url.Values{"current": {old}, "new_password": {next}}).want(t, http.StatusOK)
	if here.signedInAs() == "" || other.signedInAs() != "" {
		t.Errorf("改口令的这一台: %q, 别的设备: %q", here.signedInAs(), other.signedInAs())
	}
	if p := other.passwordSignIn("alice", old); p.Status == http.StatusSeeOther {
		t.Error("旧口令还能登录")
	}
	other.passwordSignIn("alice", next).want(t, http.StatusSeeOther)

	social := ta.newBrowser()
	social.socialSignIn(newUpstreamUser("s-")).want(t, http.StatusSeeOther)
	if home := social.get("/"); strings.Contains(home.Body, "/account/password") {
		t.Error("第三方账号的首页上有改口令")
	}
	social.post("/account/password", url.Values{"current": {old}, "new_password": {next}}).want(t, http.StatusConflict)
	if p := ta.newBrowser().get("/account/password"); p.Status != http.StatusSeeOther {
		t.Errorf("没登录: %d", p.Status)
	}
}
