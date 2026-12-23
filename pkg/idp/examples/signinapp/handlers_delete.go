package signinapp

import (
	"errors"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/sociallogin"
)

// 注销当前账号: 按会话里记着的种类走各自的入口。

func (a *App) deleteConfirm(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentUser(r)
	if err != nil {
		a.serverError(w, r, "读当前账号", err)
		return
	}
	if s == nil {
		http.Redirect(w, r, "/login?next=/account/delete", http.StatusSeeOther)
		return
	}
	a.render(w, r, http.StatusOK, deletePage, viewOf(s))
}

// deleteAccount 注销当前账号: 本地账号走本地注册入口 (要近期认证: 会话里那次登录的认证结果), 第三方账号走第三方登录入口
// (要「刚登录过」)。不够新时让用户再登录一次 (第三方账号: 再点一次那个上游的按钮, 回来还是这个确认页)。
func (a *App) deleteAccount(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentUser(r)
	if err != nil {
		a.serverError(w, r, "读当前账号", err)
		return
	}
	if s == nil {
		http.Redirect(w, r, "/login?next=/account/delete", http.StatusSeeOther)
		return
	}
	hooks := a.deleteHooks()
	switch {
	case s.session.Kind == KindLocal:
		_, err = a.accounts.Deletion.Delete(r.Context(), s.session.Proof, hooks)
	case a.social == nil:
		err = errNoSocialLogin
	default:
		_, err = a.social.DeleteAccount(r.Context(), sociallogin.SignedIn{UserID: s.session.UserID, At: s.session.At}, hooks)
	}
	switch {
	case err == nil:
		a.sessions.end(w, r)
		a.renderMessage(w, r, http.StatusOK, message{Title: "账号已删除", LinkURL: "/", LinkText: "回首页"})
	case errors.Is(err, sociallogin.ErrReauthenticate):
		again := a.social.StartURL(s.session.Upstream, "/account/delete")
		a.renderMessage(w, r, http.StatusUnauthorized, message{Title: "请再登录一次",
			Detail: "删除账号之前要确认是你本人。", LinkURL: again, LinkText: "用 " + upstreamLabel(s.session.Upstream) + " 再登录一次"})
	case errors.Is(err, localaccount.CodeReauthRequired):
		a.renderMessage(w, r, http.StatusUnauthorized, message{Title: "请再登录一次",
			Detail: "删除账号之前要确认是你本人。", LinkURL: "/login?next=/account/delete", LinkText: "再登录一次"})
	default:
		// 中途失败: 停用最先动数据, 账号已登录不了; 由应用在服务端重试 (AdminDeleteAccount)
		a.serverError(w, r, "注销", err)
	}
}
