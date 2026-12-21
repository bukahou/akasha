package embedapp

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/securityheaders"
)

// 应用自己的页面。身份内核不画页面 (内置形): 停车的授权请求交到「继续授权」页, 同意界面与
// 「已授权的应用」由应用用自己的样式与文案画, 用户的决定交回身份内核。

// home 首页: 登录了显示「已授权的应用」的入口, 没登录显示登录的入口。
func (a *App) home(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, homePage, map[string]any{"SignedIn": a.sessions.current(r) != nil})
}

// afterUpstream 上游登录成功: 汇入本地账号模块的登录出口 (核对这个上游身份绑在这个成员上、查待办, 给出带认证方式的
// 结果), 建应用自己的会话, 回到 next。
func (a *App) afterUpstream(w http.ResponseWriter, r *http.Request, user *account.User, id account.UpstreamIdentity, next string) {
	step, err := a.accounts.SignIn.WithUpstream(r.Context(), localaccount.UpstreamSignIn{UserID: user.ID, Provider: id.Provider, Subject: id.Subject})
	if err != nil || step.Done == nil {
		a.logger.WarnContext(r.Context(), "上游登录汇入本地账号的出口失败", "err", err)
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "登录没有成功", "Detail": "请稍后再试。"})
		return
	}
	a.sessions.start(w, *step.Done, a.secure)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// upstreamFailed 上游登录没成功。这次登录是为了一次授权 (库认出了请求的句柄)、而原因是账号停用或
// 不准建号时, 把拒绝回投给客户端; 其余的显示应用自己的错误页。
func (a *App) upstreamFailed(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
	if desc := denialFor[f.Reason]; f.Handle != "" && desc != "" {
		target, err := a.engine.DenyAuthorize(r.Context(), f.Handle, "access_denied", desc)
		if err == nil {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		a.logger.WarnContext(r.Context(), "回投拒绝失败", "reason", f.Reason, "err", err)
	}
	status := http.StatusBadRequest
	switch f.Reason {
	case federation.ReasonBanned, federation.ReasonNotAdmitted:
		status = http.StatusForbidden
	case federation.ReasonUpstream:
		status = http.StatusBadGateway
	case federation.ReasonUnavailable:
		status = http.StatusServiceUnavailable
	case federation.ReasonInternal:
		status = http.StatusInternalServerError
	}
	title := "登录没有成功"
	switch f.Intent {
	case federation.IntentLink:
		title = "绑定没有成功"
	case federation.IntentReauth:
		title = "确认身份没有成功"
	}
	if f.Reason == federation.ReasonIdentityTaken || f.Reason == federation.ReasonWrongIdentity {
		status = http.StatusConflict
	}
	if f.Reason == federation.ReasonSessionMismatch {
		status = http.StatusForbidden
	}
	render(w, status, messagePage, map[string]string{"Title": title, "Detail": "原因: " + f.Reason})
}

// denialFor 上游登录失败的原因 → 回投给客户端的说明 (只有这两种回投; 别的原因重试可能就好, 留在应用里)。
var denialFor = map[string]string{
	federation.ReasonBanned:      "the account is disabled",
	federation.ReasonNotAdmitted: "the account is not permitted to sign in",
}

// continueAuthorize 「继续授权」页: 没登录先登录; 登录了就把会话里的身份交给身份内核续跑。
func (a *App) continueAuthorize(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil {
		a.toLogin(w, r)
		return
	}
	handle := r.URL.Query().Get("next")
	res, err := a.engine.ContinueAuthorize(r.Context(), handle, sess.who())
	var parked *idp.ParkedError
	switch {
	case errors.Is(err, idp.ErrReauthenticate):
		// 授权请求要求更近的登录 (max_age): 重新登录, 回到这一页
		a.toLogin(w, r)
	case errors.Is(err, idp.ErrInvalidHandle):
		render(w, http.StatusBadRequest, messagePage, map[string]string{"Title": "授权请求已失效", "Detail": "请回到原来的应用重新开始。"})
	case errors.As(err, &parked):
		render(w, http.StatusBadRequest, messagePage, map[string]string{"Title": "授权请求不能继续", "Detail": parked.Error()})
	case err != nil:
		a.serverError(w, r, err)
	case res.RedirectURL != "":
		http.Redirect(w, r, res.RedirectURL, http.StatusFound)
	default:
		// 允许之后本站会 302 去客户端的回调地址: CSP 的 form-action 要放行那个来源, 否则浏览器拦下这一跳
		w.Header().Set("Content-Security-Policy", securityheaders.ContentSecurityPolicy(originOf(res.Consent.RedirectURI)))
		render(w, http.StatusOK, consentPage, map[string]any{"P": res.Consent, "CSRF": sess.csrf, "Action": pathConsent})
	}
}

// decideConsent 同意界面的提交: 应用自己挡跨站 (会话里的令牌), 再把决定交给身份内核。
func (a *App) decideConsent(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil || !sess.checkCSRF(r) {
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "请求被拒绝", "Detail": "会话已失效, 请重新开始。"})
		return
	}
	who := sess.who()
	var (
		target string
		err    error
	)
	if r.PostFormValue("decision") == "allow" {
		target, err = a.engine.ApproveConsent(r.Context(), r.PostFormValue("ticket"), who)
	} else {
		target, err = a.engine.DenyConsent(r.Context(), r.PostFormValue("ticket"), who)
	}
	var parked *idp.ParkedError
	switch {
	case errors.Is(err, idp.ErrPromptChanged), errors.Is(err, idp.ErrReauthenticate):
		// 内容变了要重新问 / 要重新登录: 回到「继续授权」页从头来
		http.Redirect(w, r, pathContinue+"?next="+url.QueryEscape(r.PostFormValue("next")), http.StatusSeeOther)
	case errors.Is(err, idp.ErrInvalidHandle):
		render(w, http.StatusBadRequest, messagePage, map[string]string{"Title": "这次授权已失效", "Detail": "请回到原来的应用重新开始。"})
	case errors.As(err, &parked):
		render(w, http.StatusBadRequest, messagePage, map[string]string{"Title": "授权请求不能继续", "Detail": parked.Error()})
	case err != nil:
		a.serverError(w, r, err)
	default:
		http.Redirect(w, r, target, http.StatusFound)
	}
}

// showApps 「已授权的应用」: 当前成员授权过的客户端, 每一行可以撤销。
func (a *App) showApps(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil {
		a.toLogin(w, r)
		return
	}
	apps, err := a.engine.AuthorizedApps(r.Context(), sess.member)
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	render(w, http.StatusOK, appsPage, map[string]any{"Apps": apps, "CSRF": sess.csrf, "Action": pathRevoke,
		"Revoked": r.URL.Query().Get("revoked") == "1"})
}

// revokeApp 撤销一个授权: 同意记录写撤销时刻, 这个授权签出的 refresh 与未兑换的授权码立即作废。
func (a *App) revokeApp(w http.ResponseWriter, r *http.Request) {
	sess := a.sessions.current(r)
	if sess == nil || !sess.checkCSRF(r) {
		render(w, http.StatusForbidden, messagePage, map[string]string{"Title": "请求被拒绝", "Detail": "会话已失效, 请重新开始。"})
		return
	}
	if err := a.engine.RevokeAuthorization(r.Context(), sess.member, r.PostFormValue("client_id"), r.PostFormValue("resource")); err != nil {
		a.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, pathApps+"?revoked=1", http.StatusSeeOther)
}

// toLogin 去登录, 登录之后回到这个请求的地址。
func (a *App) toLogin(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, pathLogin+"?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
}

func (a *App) serverError(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.ErrorContext(r.Context(), "处理请求失败", "path", r.URL.Path, "err", err)
	render(w, http.StatusInternalServerError, messagePage, map[string]string{"Title": "出错了", "Detail": "请稍后再试。"})
}

// render 写一个页面。所有页面都不许被别的站点嵌进框架 (同意界面是点击劫持的标准目标: 透明 iframe 诱导
// 用户点「允许」; 同意凭证挡得住跨站请求, 挡不住用户本人的点击): CSP frame-ancestors 'none' 与
// X-Frame-Options DENY。CSP 用库的那一份 (与库自己的页面相同); 调用方已设了 (同意界面要放行回调来源) 就不覆盖。
func render(w http.ResponseWriter, status int, page *template.Template, data any) {
	if w.Header().Get("Content-Security-Policy") == "" {
		w.Header().Set("Content-Security-Policy", securityheaders.ContentSecurityPolicy())
	}
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// 写失败时浏览器拿到的是不完整的页面; 响应头已经发出, 没有别的补救
	_ = page.Execute(w, data)
}

var homePage = template.Must(template.New("home").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>示例应用</title>
{{if .SignedIn}}<p>已登录。<a href="/account/apps">已授权的应用</a> <a href="/account/methods">登录方式</a></p>{{else}}<p><a href="/login?return=/">登录</a></p>{{end}}</html>`))

var messagePage = template.Must(template.New("message").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>{{.Title}}</title>
<h1>{{.Title}}</h1><p>{{.Detail}}</p></html>`))

// consentPage 应用自己画的同意界面。范围的说明: 资源登记里有就用 (这个应用用英文那一份), 身份类范围用应用自己的文案。
var consentPage = template.Must(template.New("consent").Funcs(template.FuncMap{
	"scopeText": scopeText,
}).Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>授权确认</title>
<h1>{{.P.ClientName}} 请求访问你的账号</h1>
{{if .P.ClientByURL}}<p>它自称「{{.P.ClaimedName}}」(名字未经核实)。</p>{{end}}
{{if .P.Resource}}<p>要访问: {{.P.ResourceName}}</p>{{end}}
<ul>{{range .P.Scopes}}<li>{{scopeText .}}</li>{{end}}</ul>
{{if .P.LocalRedirect}}<p>结果会送回这台设备上的程序 ({{.P.RedirectURI}}), 请确认是你自己启动的。</p>{{end}}
<form method="post" action="{{.Action}}"><input type="hidden" name="ticket" value="{{.P.Ticket}}"><input type="hidden" name="next" value="{{.P.Handle}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="allow">允许</button><button name="decision" value="deny">拒绝</button></form></html>`))

var appsPage = template.Must(template.New("apps").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>已授权的应用</title>
<h1>已授权的应用</h1>{{if .Revoked}}<p>已撤销。</p>{{end}}
{{range .Apps}}<p>{{.ClientName}}{{if .Resource}} → {{.ResourceName}}{{end}}</p><form method="post" action="{{$.Action}}"><input type="hidden" name="client_id" value="{{.ClientID}}"><input type="hidden" name="resource" value="{{.Resource}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button>撤销</button></form>
{{else}}<p>还没有授权过任何应用。</p>{{end}}</html>`))

// identityScopeText 身份类范围的说明 (应用自己的文案)。
var identityScopeText = map[string]string{
	"openid":         "确认你是谁",
	"email":          "你的邮箱地址",
	"profile":        "你的名字与头像",
	"offline_access": "在你不在线时继续访问",
}

// originOf 地址的来源 (scheme://host[:port]); 解析不了返回空串 (CSP 不放行任何额外来源)。
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// endSession RP 发起的登出 (库的 /end_session 合规时调): id_token_hint 认出的就是当前会话的成员时结束会话。
// 认不出 (没给 hint) 时不动会话 —— 任何网页都能让浏览器打开 /end_session, 直接结束就是允许跨站让用户登出。
func (a *App) endSession(w http.ResponseWriter, r *http.Request, s idp.EndSessionRequest) error {
	if s.UserID != "" {
		a.sessions.endFor(w, r, s.UserID, a.secure)
	}
	return nil
}

func scopeText(s consent.ScopeInfo) string {
	if t, ok := identityScopeText[s.Name]; ok {
		return t
	}
	if d := s.Description["en"]; d != "" {
		return d
	}
	return s.Name
}
