package localapp_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 改邮箱要近期认证: 登录超过 10 分钟 → reauth_required → 近期认证 (交口令, 会话换新令牌) → 发码到新地址 → 确认。
// 确认之后: 旧地址收到通知; 其它设备的会话被踢; 这台设备原来的 access 令牌失效、换上重签的那张。
func TestLocalApp_改邮箱与近期认证(t *testing.T) {
	ta := newTestApp(t)
	laptop := ta.register("alice", "alice@example.com", "alice's long passphrase")
	phone := ta.signIn("alice", "alice's long passphrase")

	ta.clk.advance(11 * time.Minute)
	laptop.post("/account/email/start", map[string]string{"new_address": "alice@example.org"}).
		want(t, http.StatusUnauthorized, string(localaccount.CodeReauthRequired))
	r := laptop.post("/stepup/begin", nil).want(t, http.StatusOK, "")
	if r.State != string(localaccount.StepNeedFactor) || !slices.Contains(r.Offered, string(localaccount.MethodPassword)) {
		t.Fatalf("近期认证应给出口令这种方式: %s", r.Raw)
	}
	laptop.post("/session/elevate", map[string]string{"flow": r.Flow, "password": "alice's long passphrase"}).done(t)
	if r := laptop.post("/stepup/begin", nil); r.State != string(localaccount.StepDone) {
		t.Fatalf("刚认证过, 近期认证应直接走完: %s", r.Raw)
	}

	mark := ta.box.Mark()
	laptop.post("/account/email/start", map[string]string{"new_address": "alice@example.org"}).want(t, http.StatusAccepted, "")
	code := ta.mailTo(mark, "alice@example.org", purpose(messages.PurposeChangeEmail)).Code
	before := laptop.access
	laptop.post("/account/email/confirm", map[string]string{"code": code}).done(t)
	if laptop.access == before {
		t.Fatal("确认之后应换上重签的 access 令牌")
	}
	if me := laptop.get("/me").want(t, http.StatusOK, ""); me.Email != "alice@example.org" {
		t.Fatalf("新地址: %s", me.Raw)
	}
	ta.mailTo(mark, "alice@example.com", notice(messages.NoticeEmailChanged))

	stale := ta.newClient()
	stale.access = before
	stale.get("/me").want(t, http.StatusUnauthorized, "unauthorized")
	phone.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
	laptop.post("/session/refresh", nil).done(t)

	ta.signIn("alice@example.org", "alice's long passphrase")
	ta.newClient().post("/signin", map[string]string{"identifier": "alice@example.com", "password": "alice's long passphrase"}).
		want(t, http.StatusUnauthorized, "")
}

// 自助注销走库的编排: 之后登录、续期、旧的 access 令牌都不行; 凭证不够新时先要近期认证。
// 管理员删人走同一个编排; 至少留一个管理员 (应用的钩子否决, 什么都没动)。
func TestLocalApp_注销(t *testing.T) {
	ta := newTestApp(t)
	alice := ta.register("alice", "alice@example.com", "alice's long passphrase")
	aliceID := alice.get("/me").UserID
	if ta.leftovers(aliceID) == 0 {
		t.Fatal("阳性对照: 注销之前库里应有她的口令与会话")
	}
	alice.post("/account/delete", nil).want(t, http.StatusNoContent, "")
	if n := ta.leftovers(aliceID); n != 0 {
		t.Fatalf("注销之后库里还留着 %d 行", n)
	}
	alice.get("/me").want(t, http.StatusUnauthorized, "")
	alice.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/signin", map[string]string{"identifier": "alice", "password": "alice's long passphrase"}).
		want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))

	bob := ta.register("bob", "bob@example.com", "bob's long passphrase")
	ta.clk.advance(11 * time.Minute)
	bob.post("/account/delete", nil).want(t, http.StatusUnauthorized, string(localaccount.CodeReauthRequired))

	admin := ta.admin()
	admin.post("/account/delete", nil).want(t, http.StatusConflict, "last_admin")
	admin.get("/me").want(t, http.StatusOK, "")

	me := bob.get("/me").want(t, http.StatusOK, "")
	admin.post("/admin/accounts/delete", map[string]string{"user_id": me.UserID}).want(t, http.StatusNoContent, "")
	if n := ta.leftovers(me.UserID); n != 0 {
		t.Fatalf("管理员删人之后库里还留着 %d 行", n)
	}
	bob.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/signin", map[string]string{"identifier": "bob", "password": "bob's long passphrase"}).
		want(t, http.StatusUnauthorized, "")
	// 用户名释放了: 可以重新注册
	ta.register("bob", "bob@example.com", "bob's new long passphrase")
}
