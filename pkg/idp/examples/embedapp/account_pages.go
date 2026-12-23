package embedapp

import (
	"context"
	"errors"
	"html/template"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// 账号的页面: 登录页、「登录方式」页 (列出、再绑一个上游身份、解绑)、注销。规则都在身份内核里 (一个上游身份只属于
// 一个成员、最后一种登录方式不能去掉、注销的顺序): 应用只认会话、挡跨站提交、把库的结果画出来。

const (
	pathMethods = "/account/methods"
	pathLink    = "/account/link"
	pathUnlink  = "/account/unlink"
	pathDelete  = "/account/delete"
)

// login 应用的登录页: 这个应用只有「用上游登录」一种方式 (身份内核的上游登录入口)。
// return 是登录之后回到哪里 (只认本站路径, 由身份内核核对)。
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, loginPage, map[string]string{"Upstream": a.engine.UpstreamStartURL(a.upstream, r.URL.Query().Get("return"))})
}

// showMethods 「登录方式」页: 绑着的上游身份 (各带解绑按钮; 最后一种由身份内核拒绝); 再绑一个、注销的入口。
func (a *App) showMethods(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil {
		a.toLogin(w, r)
		return
	}
	identities, err := a.engine.LinkedUpstreams(r.Context(), sess.member)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	// 绑定成功时写明绑到了哪个账号: 被登录 CSRF 登进了别人账号的人, 在这里看得出不是自己
	var account string
	if u, err := a.members.GetUserByID(r.Context(), sess.member); err == nil && u != nil {
		account = u.Email
	}
	render(w, http.StatusOK, methodsPage, map[string]any{"Identities": identities, "CSRF": sess.csrf, "Account": account,
		"Link": pathLink, "Unlink": pathUnlink, "Delete": pathDelete, "Linked": r.URL.Query().Get("linked") == "1"})
}

// signedInPost 已登录、带着会话的跨站令牌的提交; 不是就回 403。
func (a *App) signedInPost(w http.ResponseWriter, r *http.Request) *session {
	sess := a.sessions.current(r)
	if sess == nil || !sess.checkCSRF(r) {
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "请求被拒绝", "Detail": "会话已失效, 请重新开始。"})
		return nil
	}
	return sess
}

// beginLink 「绑定上游」按钮: 在这个 (已认证、已防跨站的) 响应上种往返的状态, 送去上游。绑定要近期认证:
// 登录太久的先重新登录。
func (a *App) beginLink(w http.ResponseWriter, r *http.Request) {
	sess := a.signedInPost(w, r)
	if sess == nil {
		return
	}
	target, err := a.engine.BeginLink(w, r, a.upstream, sess.who(), pathMethods+"?linked=1")
	if a.methodError(w, r, err) {
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// afterLink 绑定往返成功 (绑上了, 或本来就是这个成员的): 回「登录方式」页。
func (a *App) afterLink(w http.ResponseWriter, r *http.Request, res idp.LinkResult) {
	next := res.Next
	if next == "" {
		next = pathMethods
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// unlink 解绑一个上游身份 (最后一种登录方式不能去掉)。
func (a *App) unlink(w http.ResponseWriter, r *http.Request) {
	sess := a.signedInPost(w, r)
	if sess == nil {
		return
	}
	err := a.engine.UnlinkUpstream(r.Context(), sess.who(), r.PostFormValue("provider"), r.PostFormValue("subject"))
	if a.methodError(w, r, err) {
		return
	}
	http.Redirect(w, r, pathMethods, http.StatusSeeOther)
}

// deleteAccount 注销: 身份内核跑完整的编排 (停用、清协议状态、稳定键进墓碑、删成员), 应用结束这个成员的会话。
// 真实的应用在这之前要再要一次明确的确认 (上游再认证不一定让用户重输凭据)。
func (a *App) deleteAccount(w http.ResponseWriter, r *http.Request) {
	sess := a.signedInPost(w, r)
	if sess == nil {
		return
	}
	_, err := a.engine.DeleteAccount(r.Context(), sess.who(), account.DeleteHooks{
		// 业务数据: 这个示例没有别的表
		After: func(context.Context, account.UserID) error { return nil },
	})
	if a.methodError(w, r, err) {
		return
	}
	a.sessions.endAll(sess.member)
	render(w, http.StatusOK, messagePage, map[string]string{"Title": "账号已注销", "Detail": "这个账号的数据已经删掉了。"})
}

// methodError 登录方式与注销入口的错误画成页面; 没有错误返回 false。
func (a *App) methodError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, idp.ErrReauthenticate):
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "要重新登录", "Detail": "这个操作要近期登录过, 请重新登录再试。"})
	case errors.Is(err, idp.ErrLastSignInMethod):
		render(w, http.StatusConflict, messagePage, map[string]string{"Title": "不能去掉", "Detail": "这是账号仅剩的一种登录方式。"})
	case errors.Is(err, idp.ErrUpstreamNotLinked):
		render(w, http.StatusNotFound, messagePage, map[string]string{"Title": "没有这个登录方式", "Detail": "它可能已经解绑了, 请刷新页面。"})
	case errors.Is(err, idp.ErrAccountDisabled):
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "账号不可用", "Detail": "请联系管理员。"})
	default:
		a.serverError(w, r, err)
	}
	return true
}

// sessionUser 带意图的上游往返回来时, 这个浏览器现在登录的成员 (身份内核核对就是发起往返的那个人)。
func (a *App) sessionUser(r *http.Request) (account.UserID, bool) {
	if sess := a.sessions.current(r); sess != nil {
		return sess.member, true
	}
	return "", false
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录</title>
<p><a href="{{.Upstream}}">用上游登录</a></p></html>`))

var methodsPage = template.Must(template.New("methods").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录方式</title>
<h1>登录方式</h1>{{if .Linked}}<p>已绑定到账号 {{.Account}}。</p>{{end}}
{{range .Identities}}<p>{{.Provider}} {{.Subject}}</p><form method="post" action="{{$.Unlink}}"><input type="hidden" name="provider" value="{{.Provider}}"><input type="hidden" name="subject" value="{{.Subject}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>解绑</button></form>
{{end}}<form method="post" action="{{.Link}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>再绑一个上游身份</button></form>
<form method="post" action="{{.Delete}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>注销账号</button></form></html>`))
