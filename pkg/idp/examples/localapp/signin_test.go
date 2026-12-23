package localapp_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 启动时建的第一个管理员: 首次登录得到「必须改口令」这项待办, 改完才拿到会话; 之后旧的初始口令不再能用。
func TestLocalApp_管理员首次登录要改口令(t *testing.T) {
	ta := newTestApp(t)
	c := ta.newClient()
	r := c.post("/signin", map[string]string{"identifier": "root", "password": adminInitial}).want(t, http.StatusOK, "")
	if r.State != string(localaccount.StepNeedAction) || !slices.Equal(r.Actions, []string{string(localaccount.ActionChangePassword)}) || r.Flow == "" || r.AccessToken != "" {
		t.Fatalf("首次登录应得到改口令的待办、还没有会话: %s", r.Raw)
	}
	bad := c.post("/signin/action", map[string]string{"flow": r.Flow, "new_password": "short"}).want(t, http.StatusUnprocessableEntity, string(localaccount.CodePasswordRejected))
	if len(bad.Problems) == 0 || bad.Problems[0].Problem != localaccount.ProblemTooShort {
		t.Fatalf("口令问题: %s", bad.Raw)
	}
	c.post("/signin/action", map[string]string{"flow": r.Flow, "new_password": adminPassword}).done(t)
	if me := c.get("/me").want(t, http.StatusOK, ""); me.Role != "admin" {
		t.Fatalf("/me: %s", me.Raw)
	}
	ta.newClient().post("/signin", map[string]string{"identifier": "root", "password": adminInitial}).want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))
	ta.signIn("root", adminPassword)
}

// 自助注册 → 两台设备 → 列出、踢掉一台; refresh 每次轮换, 拿换掉的旧 refresh 来 = 重放, 这个人的全部会话被吊销; 登出。
func TestLocalApp_注册登录与会话(t *testing.T) {
	ta := newTestApp(t)
	laptop := ta.register("alice", "alice@example.com", "alice's long passphrase")
	phone := ta.signIn("alice@example.com", "alice's long passphrase")

	var list []struct {
		SessionID string `json:"session_id"`
		Current   bool   `json:"current"`
	}
	r := laptop.get("/account/sessions").want(t, http.StatusOK, "")
	if err := json.Unmarshal(r.Raw, &list); err != nil || len(list) != 2 {
		t.Fatalf("两台设备的会话: %s", r.Raw)
	}
	var other string
	for _, s := range list {
		if !s.Current {
			other = s.SessionID
		}
	}
	laptop.post("/account/sessions/revoke", map[string]string{"session_id": other}).want(t, http.StatusNoContent, "")
	phone.post("/session/refresh", nil).want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))

	stolen := laptop.refreshCookie()
	laptop.post("/session/refresh", nil).done(t)
	laptop.get("/me").want(t, http.StatusOK, "")
	if laptop.refreshCookie() == stolen {
		t.Fatal("续期之后 refresh 应当换了")
	}
	attacker := ta.newClient()
	attacker.header.Set("Cookie", "app_refresh="+stolen)
	attacker.post("/session/refresh", nil).want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))
	laptop.post("/session/refresh", nil).want(t, http.StatusUnauthorized, string(localaccount.CodeInvalidCredentials))
	if ta.app.EventCount(audit.SessionReplayDetected) != 1 {
		t.Fatal("重放应当留下 session.replay_detected")
	}

	tablet := ta.signIn("alice", "alice's long passphrase")
	tablet.post("/session/signout", nil).want(t, http.StatusNoContent, "")
	tablet.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
}

// 找回: 不存在的地址对外同样成功、不发信; 设了新口令之后, 原来的会话与 access 令牌全部失效。
func TestLocalApp_找回(t *testing.T) {
	ta := newTestApp(t)
	laptop := ta.register("alice", "alice@example.com", "alice's long passphrase")
	c := ta.newClient()
	mark := ta.box.Mark()
	c.post("/recovery/start", map[string]string{"address": "nobody@example.com"}).want(t, http.StatusAccepted, "")
	c.post("/recovery/start", map[string]string{"address": "alice@example.com"}).want(t, http.StatusAccepted, "")
	code := ta.mailTo(mark, "alice@example.com", purpose(messages.PurposeRecoverPassword)).Code
	for _, m := range ta.box.Since(mark) {
		if m.To == "nobody@example.com" {
			t.Fatal("不存在的地址不该收到信")
		}
	}

	c.post("/recovery/complete", map[string]string{"address": "alice@example.com", "code": "000000", "new_password": "a brand new passphrase"}).
		want(t, http.StatusBadRequest, string(localaccount.CodeInvalidCode))
	c.post("/recovery/complete", map[string]string{"address": "alice@example.com", "code": code, "new_password": "short"}).
		want(t, http.StatusUnprocessableEntity, string(localaccount.CodePasswordRejected))
	c.post("/recovery/complete", map[string]string{"address": "alice@example.com", "code": code, "new_password": "a brand new passphrase"}).done(t)
	ta.mailTo(mark, "alice@example.com", notice(messages.NoticeRecoveryCompleted))

	laptop.get("/me").want(t, http.StatusUnauthorized, "unauthorized")
	laptop.post("/session/refresh", nil).want(t, http.StatusUnauthorized, "")
	ta.newClient().post("/signin", map[string]string{"identifier": "alice", "password": "alice's long passphrase"}).want(t, http.StatusUnauthorized, "")
	ta.signIn("alice", "a brand new passphrase")
}
