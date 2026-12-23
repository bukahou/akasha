package signinapp

import (
	"net/http"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 登录过的设备的凭据 (localaccount.DeviceCredentials) 由应用存进 cookie: 走完口令登录、注册、找回时库给出新的整段, 之后原样带上。
// 有了它, 知道登录名的人连续输错锁不住这台设备。它不能代替登录, 登出时留着。第三方登录不用它。

func (a *App) secureCookies() bool { return strings.HasPrefix(a.cfg.BaseURL, "https://") }

// deviceCookieName https 时用 __Host- 前缀: 浏览器只收本域名自己设的 (要 Secure、Path=/、不带 Domain), 子域名盖不掉它。
func (a *App) deviceCookieName() string {
	if a.secureCookies() {
		return "__Host-signinapp_device"
	}
	return "signinapp_device"
}

func (a *App) heldDevice(r *http.Request) localaccount.DeviceCredentials {
	c, err := r.Cookie(a.deviceCookieName())
	if err != nil {
		return ""
	}
	return localaccount.DeviceCredentials(c.Value)
}

func (a *App) storeDevice(w http.ResponseWriter, held localaccount.DeviceCredentials) {
	if held == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.deviceCookieName(), Value: string(held), Path: "/",
		MaxAge: int(localaccount.DeviceCredentialsMaxAge / time.Second), HttpOnly: true, Secure: a.secureCookies(), SameSite: http.SameSiteLaxMode})
}
