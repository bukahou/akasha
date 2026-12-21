package embedapp

import (
	"context"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// 本地账号的页面 (用法 ③): 口令登录、「登录方式」页 (列出、绑定上游、解绑)、注销。规则都在库里 (本地账号模块与身份内核):
// 应用只认会话、挡跨站提交、把库的结果画出来。

const (
	pathPasswordLogin = "/login/password"
	pathMethods       = "/account/methods"
	pathLink          = "/account/link"
	pathUnlink        = "/account/unlink"
	pathDelete        = "/account/delete"
)

// login 应用的登录页: 用邮箱与口令登录, 或用上游登录 (身份内核的上游登录入口)。return 是登录之后回到哪里 (只认本站路径)。
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	back := r.URL.Query().Get("return")
	render(w, http.StatusOK, loginPage, map[string]string{"Return": back, "Action": pathPasswordLogin,
		"Upstream": a.engine.UpstreamStartURL(a.upstream, back)})
}

// passwordLogin 口令登录: 交给本地账号模块 (找人、限次、校验、升级哈希、待办); 走完了建会话, 回到 return。
// 先挡跨站的提交 (登录 CSRF): 别的站点让受害者的浏览器以攻击者的口令登录, 受害者之后在「登录方式」页点绑定, 绑上的是攻击者的账号。
func (a *App) passwordLogin(w http.ResponseWriter, r *http.Request) {
	if err := a.loginGuard.Check(r); err != nil {
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "请求被拒绝", "Detail": "请从本站的登录页登录。"})
		return
	}
	step, err := a.accounts.SignIn.WithPassword(r.Context(), localaccount.PasswordSignIn{
		Identifier: r.PostFormValue("email"), Password: r.PostFormValue("password"),
	})
	switch {
	case errors.Is(err, localaccount.CodeAccountDisabled) && a.denyParked(w, r, r.PostFormValue("return")):
		// 这次登录是为了一次授权: 停用的成员, 把拒绝回投给客户端 (与上游登录时账号停用的做法相同)
		return
	case errors.Is(err, localaccount.CodeThrottled):
		render(w, http.StatusTooManyRequests, messagePage, map[string]string{"Title": "尝试次数太多", "Detail": "请稍后再试。"})
		return
	case err != nil:
		render(w, http.StatusUnauthorized, messagePage, map[string]string{"Title": "登录没有成功", "Detail": "邮箱或口令不对。"})
		return
	case step.Done == nil:
		// 这个示例不开登录后的待办 (必须验邮箱、必须改口令……); 开了的应用在这里接着画待办
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "还有要做的事", "Detail": "这个示例不处理登录后的待办。"})
		return
	}
	a.sessions.start(w, *step.Done, a.secure)
	back := r.PostFormValue("return")
	if !rp.DefaultSafeNext(back) {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// denyParked back 是「继续授权」页 (带着停车请求的句柄) 时, 把 access_denied 回投给客户端并跳过去; 不是返回 false。
func (a *App) denyParked(w http.ResponseWriter, r *http.Request, back string) bool {
	u, err := url.Parse(back)
	if err != nil || u.Path != pathContinue || u.Query().Get("next") == "" {
		return false
	}
	target, err := a.engine.DenyAuthorize(r.Context(), u.Query().Get("next"), "access_denied", denialFor[federation.ReasonBanned])
	if err != nil {
		a.logger.WarnContext(r.Context(), "回投拒绝失败", "err", err)
		return false
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
	return true
}

// showMethods 「登录方式」页: 口令与绑着的上游身份, 各自能不能单独去掉; 绑定、解绑、注销的入口。
func (a *App) showMethods(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil {
		a.toLogin(w, r)
		return
	}
	methods, err := a.accounts.Methods.List(r.Context(), sess.member)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	// 绑定成功时写明绑到了哪个账号: 被登录 CSRF 登进了别人账号的人, 在这里看得出不是自己
	var account string
	if u, err := a.members.GetUserByID(r.Context(), sess.member); err == nil && u != nil {
		account = u.Email
	}
	render(w, http.StatusOK, methodsPage, map[string]any{"Methods": methods, "CSRF": sess.csrf, "Account": account,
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

// deleteAccount 注销: 身份内核跑完整的编排 (停用、清本地凭据、清协议状态、稳定键进墓碑、删成员), 应用结束这个成员的会话。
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

// sourceKey 请求的来源 (口令登录按来源计失败次数): 对端地址。在反向代理后面的应用要改成解析可信代理写的头。
type sourceKey struct{}

func withSource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, host)))
	})
}

func sourceOf(ctx context.Context) string {
	s, _ := ctx.Value(sourceKey{}).(string)
	return s
}

// AddPasswordMember 建一个用邮箱与口令登录的成员 (邮箱记为已验证)。示例借用「启动时建第一个管理员」的入口建号, 给测试与
// 演示用; 正式的应用由管理员建号并发设定码 (见 examples/localapp)。
func (a *App) AddPasswordMember(ctx context.Context, email, name, password string) (account.UserID, error) {
	return a.accounts.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Email: email, Name: name, Password: password, SkipMustChange: true})
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录</title>
<form method="post" action="{{.Action}}"><input type="hidden" name="return" value="{{.Return}}">
<input name="email" type="email" autocomplete="username"><input name="password" type="password" autocomplete="current-password">
<button>登录</button></form><p><a href="{{.Upstream}}">用上游登录</a></p></html>`))

var methodsPage = template.Must(template.New("methods").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录方式</title>
<h1>登录方式</h1>{{if .Linked}}<p>已绑定到账号 {{.Account}}。</p>{{end}}
{{range .Methods}}<p>{{.Kind}} {{.Label}}</p>{{if and .Removable .Provider}}<form method="post" action="{{$.Unlink}}"><input type="hidden" name="provider" value="{{.Provider}}"><input type="hidden" name="subject" value="{{.Subject}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>解绑</button></form>{{end}}
{{end}}<form method="post" action="{{.Link}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>绑定上游</button></form>
<form method="post" action="{{.Delete}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>注销账号</button></form></html>`))
