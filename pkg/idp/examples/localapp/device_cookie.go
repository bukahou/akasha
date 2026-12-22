package localapp

import (
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 登录过的设备的凭据 (localaccount.DeviceCredentials) 由应用存: 走完登录时库给出新的整段, 存进 cookie, 之后每次登录、注册、找回、
// 凭设定码设口令都带上。有了它, 知道登录名的人连续输错锁不住这台设备。它与 refresh 不同: 不能代替登录, 登出时留着
// (删掉的话下次登录又成了新设备)。

// deviceCookieName https 时用 __Host- 前缀: 浏览器只收本域名自己设的 (要 Secure、Path=/、不带 Domain), 子域名盖不掉它。
func (a *App) deviceCookieName() string {
	if a.secure {
		return "__Host-app_device"
	}
	return "app_device"
}

// heldDevice 这台设备上存着的那段; 没有时为空 (库当成新设备)。
func (a *App) heldDevice(r *http.Request) localaccount.DeviceCredentials {
	c, err := r.Cookie(a.deviceCookieName())
	if err != nil {
		return ""
	}
	return localaccount.DeviceCredentials(c.Value)
}

// storeDevice 走完登录时存下新的一段; 为空 (还有待办) 时不动原来的。
func (a *App) storeDevice(w http.ResponseWriter, held localaccount.DeviceCredentials) {
	if held == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.deviceCookieName(), Value: string(held), Path: "/",
		MaxAge: int(localaccount.DeviceCredentialsMaxAge / time.Second), HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
}
