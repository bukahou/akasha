package signinapp

import (
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 改口令 (只有本地账号), 与口令换掉之后应用另外要做的。

func (a *App) passwordForm(w http.ResponseWriter, r *http.Request) {
	if s := a.localUserOrLogin(w, r); s != nil {
		a.render(w, r, http.StatusOK, passwordPage, nil)
	}
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	s := a.localUserOrLogin(w, r)
	if s == nil {
		return
	}
	keep := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		keep = c.Value
	}
	changed, err := a.accounts.Password.Change(r.Context(), localaccount.PasswordChange{
		UserID: s.session.UserID, Current: r.PostFormValue("current"), New: r.PostFormValue("new_password"), KeepSession: keep, Device: a.heldDevice(r),
	})
	if err != nil {
		a.localFailed(w, r, "口令没有改", err)
		return
	}
	a.storeDevice(w, changed.Device)
	if !a.afterPasswordReplaced(w, r, s.session.UserID) {
		return
	}
	a.renderMessage(w, r, http.StatusOK, message{Title: "口令改好了", LinkURL: "/", LinkText: "回首页"})
}

// localUserOrLogin 现在登录的本地账号; 没登录、或是第三方账号时已经写出了响应, 返回 nil。
func (a *App) localUserOrLogin(w http.ResponseWriter, r *http.Request) *signedIn {
	s, err := a.currentUser(r)
	switch {
	case err != nil:
		a.serverError(w, r, "读当前账号", err)
	case s == nil:
		http.Redirect(w, r, "/login?next=/account/password", http.StatusSeeOther)
	case s.session.Kind != KindLocal:
		a.renderMessage(w, r, http.StatusConflict, message{Title: "这个账号没有口令", Detail: "它用第三方登录。", LinkURL: "/", LinkText: "回首页"})
	default:
		return s
	}
	return nil
}

// finishRecovery 找回成功: 口令已经换了, 先做应用另外要做的, 再登录。
// 流程没走完 (登录后还有待办) 时拿不到是谁; 这个示例的策略里没有待办, 走不到。开了待办的应用要在最后一步做同一件事。
func (a *App) finishRecovery(w http.ResponseWriter, r *http.Request, step *localaccount.Step) {
	if step.Done != nil && !a.afterPasswordReplaced(w, r, step.Done.UserID) {
		return
	}
	a.finishLocalStep(w, r, step, "")
}

// afterPasswordReplaced 口令换掉之后 (改口令、找回) 应用另外要做的 (Config.PasswordReplaced)。没做完时如实告诉用户:
// 口令已经是新的了, 但还有事没做完; 返回 false = 响应已经写出。
func (a *App) afterPasswordReplaced(w http.ResponseWriter, r *http.Request, id account.UserID) bool {
	if a.cfg.PasswordReplaced == nil {
		return true
	}
	if err := a.cfg.PasswordReplaced(r.Context(), id); err != nil {
		a.logger.ErrorContext(r.Context(), "口令换掉之后的事没做完", "user", string(id), "err", err)
		a.renderMessage(w, r, http.StatusInternalServerError, message{Title: "口令改好了, 但还有事没做完",
			Detail: "连着的外部程序可能没有全部断开。请用新口令登录, 到「已连接的程序」里检查。", LinkURL: "/login", LinkText: "去登录"})
		return false
	}
	return true
}
