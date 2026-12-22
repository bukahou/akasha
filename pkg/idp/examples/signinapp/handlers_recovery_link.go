package signinapp

import (
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 找回信里的长链接 (localaccount.Config.RecoveryLink)。打开它只到「填新口令」那一页, 提交时才用掉: 邮箱的安全扫描会预先打开
// 信里的链接。随机串不留在地址栏: 收到就存进只发往这几个地址的短期 cookie, 跳到不带它的地址 —— 浏览器历史、
// 页面里别的请求的 Referer 都看不到它。应用前面的代理不要把 recoveryLinkPath 的查询串写进访问日志。

const (
	recoveryLinkPath    = "/recovery/link"
	recoveryLinkNewPath = recoveryLinkPath + "/new"
	recoveryLinkCookie  = "signinapp_recovery"
	recoveryLinkWait    = 30 * time.Minute
)

// recoveryLinkURL 域名取自部署的配置, 不取自请求的 Host (那是申请的人随便写的)。
func (a *App) recoveryLinkURL(token localaccount.RecoveryLinkToken) string {
	return a.cfg.BaseURL + recoveryLinkPath + "?token=" + string(token)
}

func (a *App) openRecoveryLink(w http.ResponseWriter, r *http.Request) {
	a.setRecoveryLinkCookie(w, r.URL.Query().Get("token"), int(recoveryLinkWait/time.Second))
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, recoveryLinkNewPath, http.StatusSeeOther)
}

func (a *App) setRecoveryLinkCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: recoveryLinkCookie, Value: token, Path: recoveryLinkPath, MaxAge: maxAge,
		HttpOnly: true, Secure: a.secureCookies(), SameSite: http.SameSiteLaxMode})
}

func (a *App) recoveryLinkForm(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, recoveryLinkPage, nil)
}

// recoveryLinkComplete 口令不合格时链接没有用掉: 回到表单再填一次。
func (a *App) recoveryLinkComplete(w http.ResponseWriter, r *http.Request) {
	var token string
	if c, err := r.Cookie(recoveryLinkCookie); err == nil {
		token = c.Value
	}
	step, err := a.accounts.Recovery.Complete(r.Context(), localaccount.RecoveryCompletion{
		Link: localaccount.RecoveryLinkToken(token), NewPassword: r.PostFormValue("new_password"), Device: a.heldDevice(r),
	})
	if err != nil {
		a.localFailed(w, r, "找回没有成功", err)
		return
	}
	a.setRecoveryLinkCookie(w, "", -1)
	a.finishLocalStep(w, r, step, "")
}
