package localapp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/localapp"
)

const alicePassword = "alice's long passphrase"

// lock 别人连续输错 alice 的口令, 直到账号维度被限。
func (ta *testApp) lock() {
	ta.t.Helper()
	for range localaccount.DefaultThrottleRules().Threshold + 1 {
		ta.newClient().post("/signin", map[string]string{"identifier": "alice", "password": "wrong passphrase"})
	}
	ta.newClient().post("/signin", map[string]string{"identifier": "alice", "password": alicePassword}).want(ta.t, http.StatusTooManyRequests, string(localaccount.CodeThrottled))
}

// 别人连续输错之后: 登录过的设备 (登出过也算) 照样登得进、照样找回得了, 新设备被限。
func TestLocalApp_登录过的设备不被别人锁住(t *testing.T) {
	ta := newTestApp(t)
	laptop := ta.register("alice", "alice@example.com", alicePassword)
	laptop.post("/session/signout", nil).want(t, http.StatusNoContent, "")
	ta.lock()
	laptop.post("/signin", map[string]string{"identifier": "alice", "password": alicePassword}).done(t)

	mark := ta.box.Mark()
	laptop.post("/recovery/start", map[string]string{"address": "alice@example.com"}).want(t, http.StatusAccepted, "")
	code := ta.mailTo(mark, "alice@example.com", purpose(messages.PurposeRecoverPassword)).Code
	laptop.post("/recovery/complete", map[string]string{"address": "alice@example.com", "code": code, "new_password": "a brand new passphrase"}).done(t)
}

// 新设备凭信里的链接: 随机串在片段里 (不发给服务器), 前端取出来交给 /recovery/complete, 不用再报地址。
func TestLocalApp_凭链接找回(t *testing.T) {
	ta := newTestApp(t)
	ta.register("alice", "alice@example.com", alicePassword)
	ta.lock()
	c := ta.newClient()
	mark := ta.box.Mark()
	c.post("/recovery/start", map[string]string{"address": "alice@example.com"}).want(t, http.StatusAccepted, "")
	mail := ta.mailTo(mark, "alice@example.com", purpose(messages.PurposeRecoverPassword))
	token, ok := strings.CutPrefix(mail.Link, ta.srv.URL+"/recovery#token=")
	if !ok || !strings.Contains(mail.Text, mail.Link) {
		t.Fatalf("信里没有链接: %q", mail.Link)
	}
	c.post("/recovery/complete", map[string]string{"token": "wrong", "new_password": "a brand new passphrase"}).want(t, http.StatusBadRequest, string(localaccount.CodeInvalidCode))
	c.post("/recovery/complete", map[string]string{"token": token, "new_password": "short"}).want(t, http.StatusUnprocessableEntity, string(localaccount.CodePasswordRejected))
	c.post("/recovery/complete", map[string]string{"token": token, "new_password": "a brand new passphrase"}).done(t)
	c.post("/signin", map[string]string{"identifier": "alice", "password": "a brand new passphrase"}).done(t)
}

// 设备 cookie 的属性: HttpOnly、SameSite=Lax、180 天; https 时带 Secure 与 __Host- 前缀。
func TestLocalApp_设备的cookie(t *testing.T) {
	for base, name := range map[string]string{"https://app.example.com": "__Host-app_device", "http://localhost:8080": "app_device"} {
		ta := newTestApp(t, func(c *localapp.Config) {
			c.BaseURL, c.Admin.Password = base, adminPassword
		})
		send := func(path, body string) *http.Response {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			w := httptest.NewRecorder()
			ta.app.Handler().ServeHTTP(w, req)
			return w.Result()
		}
		for _, ck := range send("/signin", `{"identifier":"root","password":"`+adminPassword+`"}`).Cookies() {
			t.Errorf("还有待办时不该种 cookie: %s", ck.Name)
		}
		mark := ta.box.Mark()
		if resp := send("/register/start", `{"username":"alice","email":"alice@example.com"}`); resp.StatusCode != http.StatusAccepted {
			t.Fatal(resp.Status)
		}
		code := ta.mailTo(mark, "alice@example.com", purpose(messages.PurposeRegister)).Code
		resp := send("/register/complete", `{"username":"alice","email":"alice@example.com","code":"`+code+`","password":"`+alicePassword+`"}`)
		ck := resp.Cookies()[0]
		if ck.Name != name || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" ||
			ck.MaxAge != 180*24*3600 || ck.Secure != strings.HasPrefix(base, "https://") || len(ck.Value) > localaccount.MaxDeviceCredentialsBytes {
			t.Errorf("%s: %+v", base, ck)
		}
	}
}
