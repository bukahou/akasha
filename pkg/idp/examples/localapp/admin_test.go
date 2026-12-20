package localapp_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/localapp"
)

// 管理员建号 (不带口令) → 发设定码交回给管理员 → 本人凭「登录名 + 码」自己设口令。码只能用一次。
// 怀疑口令泄露: 发重置码并立即作废旧口令 (revoke_now) —— 旧口令与已签出的令牌当场失效, 只有拿到码的本人能设新口令。
func TestLocalApp_管理员发起重置(t *testing.T) {
	ta := newTestApp(t)
	admin := ta.admin()
	member := ta.register("bob", "bob@example.com", "bob's long passphrase")
	member.post("/admin/accounts", map[string]string{"username": "mallory"}).want(t, http.StatusForbidden, "forbidden")

	// 管理员确认过这个邮箱属于本人 (之后通知、找回都发到这里; 没确认的邮箱不发)
	created := admin.post("/admin/accounts", map[string]any{"username": "carol", "email": "carol@example.com", "email_verified": true}).
		want(t, http.StatusCreated, "")
	invite := admin.post("/admin/setup-codes", map[string]string{"user_id": created.UserID, "reason": "invite"}).want(t, http.StatusOK, "")
	if invite.Identifier != "carol" || invite.Code == "" {
		t.Fatalf("交回的设定码: %s", invite.Raw)
	}
	if invite.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("带码的响应不得缓存")
	}
	carol := ta.newClient()
	carol.post("/setup/accept", map[string]string{"identifier": invite.Identifier, "code": invite.Code, "password": "carol's own passphrase"}).done(t)
	ta.newClient().post("/setup/accept", map[string]string{"identifier": "carol", "code": invite.Code, "password": "someone else's passphrase"}).
		want(t, http.StatusBadRequest, string(localaccount.CodeInvalidCode))

	// 吊销纪元按整秒判: 凭码设口令时纪元推到了下一秒起点, 之后签的令牌 iat 就是那一刻, 同一秒里再推一次挡不住它
	// (真实的时钟会走; 这里拨一秒)
	ta.clk.advance(time.Second)
	mark := ta.box.Mark()
	reset := admin.post("/admin/setup-codes", map[string]any{"user_id": created.UserID, "reason": "reset", "revoke_now": true}).want(t, http.StatusOK, "")
	if reset.RevokedSessions != 1 {
		t.Fatalf("应踢掉本人的一条会话: %s", reset.Raw)
	}
	carol.get("/me").want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/signin", map[string]string{"identifier": "carol", "password": "carol's own passphrase"}).want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/setup/accept", map[string]string{"identifier": "carol", "code": reset.Code, "password": "carol's next passphrase"}).done(t)
	ta.signIn("carol", "carol's next passphrase")
	ta.mailTo(mark, "carol@example.com", notice(messages.NoticeSetupIssued))

	adminID := admin.get("/me").UserID
	for _, e := range ta.ev.find(audit.SetupCodeIssued) {
		if string(e.Actor) != adminID {
			t.Fatalf("管理面的事件应带操作者: %+v", e)
		}
	}
}

// 封禁: 应用改自己的状态, 再让库踢掉会话并推进纪元 —— 已签出的令牌立即失效, 之后口令对了也只得到 account_disabled。
func TestLocalApp_封禁(t *testing.T) {
	ta := newTestApp(t)
	admin := ta.admin()
	bob := ta.register("bob", "bob@example.com", "bob's long passphrase")
	id := bob.get("/me").UserID
	if r := admin.post("/admin/accounts/suspend", map[string]string{"user_id": id}).want(t, http.StatusOK, ""); r.RevokedSessions != 1 {
		t.Fatalf("%s", r.Raw)
	}
	bob.get("/me").want(t, http.StatusUnauthorized, "")
	bob.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/signin", map[string]string{"identifier": "bob", "password": "bob's long passphrase"}).
		want(t, http.StatusForbidden, string(localaccount.CodeAccountDisabled))
}

// 没配发信的部署: 自助注册与找回关闭 (发信不可用在任何账号查找之前回答); 管理员建号 → 设定码交回 → 本人设口令照样能走。
// 发信在运行中变得不可用时同样先回答。
func TestLocalApp_没配发信(t *testing.T) {
	ta := newTestApp(t, func(c *localapp.Config) { c.Mail = nil })
	c := ta.newClient()
	c.post("/register/start", map[string]string{"username": "alice", "email": "alice@example.com"}).
		want(t, http.StatusForbidden, string(localaccount.CodeMethodNotAllowed))
	c.post("/recovery/start", map[string]string{"address": "root@example.com"}).
		want(t, http.StatusServiceUnavailable, string(localaccount.CodeDeliveryUnavailable))

	admin := ta.admin()
	created := admin.post("/admin/accounts", map[string]string{"username": "dave"}).want(t, http.StatusCreated, "")
	admin.post("/admin/setup-codes", map[string]string{"user_id": created.UserID, "reason": "invite", "delivery": "send"}).
		want(t, http.StatusServiceUnavailable, string(localaccount.CodeDeliveryUnavailable))
	invite := admin.post("/admin/setup-codes", map[string]string{"user_id": created.UserID, "reason": "invite"}).want(t, http.StatusOK, "")
	ta.newClient().post("/setup/accept", map[string]string{"identifier": invite.Identifier, "code": invite.Code, "password": "dave's own passphrase"}).done(t)
	ta.signIn("dave", "dave's own passphrase")

	withMail := newTestApp(t)
	withMail.box.SetAvailable(false)
	withMail.newClient().post("/recovery/start", map[string]string{"address": "root@example.com"}).
		want(t, http.StatusServiceUnavailable, string(localaccount.CodeDeliveryUnavailable))
}
