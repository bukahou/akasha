package mcpapp

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/securityheaders"

	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
)

// allowPage 「允许 / 拒绝」页。最显眼的是网址的主机名; 程序自称的名字没有人核实过, 照实写出来。
var allowPage = signinapp.Page("allow", `<h1>{{.Prompt.Program.Name}} 想用你的账号</h1>
<p>现在的账号: <strong>{{.Visitor.Display}}</strong> ({{.Visitor.KindLabel}}{{if .Visitor.Email}}, {{.Visitor.Email}}{{end}})</p>
<p>它要访问「{{.Prompt.ServerName}}」, 能做这些:</p>
<ul>{{range .Permissions}}<li>{{.}}</li>{{end}}</ul>
{{if .Prompt.Program.ClaimedName}}<p>它自称「{{.Prompt.Program.ClaimedName}}」, 这个名字没有核实过。</p>{{end}}
{{if .Prompt.LocalRedirect}}<p><strong>结果会交给这台电脑上的一个程序。</strong>只有刚刚是你自己在这台电脑上发起连接的, 才点允许。</p>{{end}}
<p>允许之后, 可以随时在「已连接的程序」里断开。</p>
<form method="post" action="`+allowPath+`">
<input type="hidden" name="ticket" value="{{.Prompt.Ticket}}"><input type="hidden" name="request" value="{{.Prompt.Handle}}">
<button name="decision" value="allow">允许</button> <button name="decision" value="deny">拒绝</button></form>`)

var programsPageTemplate = signinapp.Page("programs", `<h1>已连接的程序</h1>
{{if not .Rows}}<p>没有程序连着这个账号。</p>{{end}}
{{range .Rows}}<h2>{{.Connection.Program.Name}}</h2>
{{if .Connection.Program.ClaimedName}}<p>自称「{{.Connection.Program.ClaimedName}}」, 没有核实过。</p>{{end}}
<ul>{{range .Permissions}}<li>{{.}}</li>{{end}}</ul>
<p>连接于 {{.Connection.ConnectedAt.Format "2006-01-02 15:04"}}{{if not .Connection.LastUsedAt.IsZero}} · 最近使用 {{.Connection.LastUsedAt.Format "2006-01-02 15:04"}} 前后{{end}}</p>
<form method="post" action="`+programsPath+`/disconnect"><input type="hidden" name="program" value="{{.Connection.Program.ID}}"><button>断开</button></form>{{end}}
<p><a href="/">回首页</a></p>`)

// permissionsOf 每种权限的说明; 没写说明的用名字。
func permissionsOf(scopes []resource.Scope) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		text := s.Description["zh-CN"]
		if text == "" {
			text = s.Name
		}
		out = append(out, text)
	}
	return out
}

// visitorOrLogin 现在登录的人; 没登录时送去登录页 (登录完回到 back), 返回 nil。
func (a *App) visitorOrLogin(w http.ResponseWriter, r *http.Request, back string) *signinapp.Visitor {
	v, err := a.signIn.VisitorOf(r)
	if err != nil {
		a.signIn.ServerError(w, r, "读当前账号", err)
		return nil
	}
	if v == nil {
		http.Redirect(w, r, "/login?"+url.Values{"next": {back}}.Encode(), http.StatusSeeOther)
	}
	return v
}

// allowForm 程序来连接时浏览器到这里: 没登录先登录, 然后问用户 (同意过、还管用的不再问, 直接回程序)。
func (a *App) allowForm(w http.ResponseWriter, r *http.Request) {
	handle := r.URL.Query().Get("request")
	back := allowPath + "?" + url.Values{"request": {handle}}.Encode()
	visitor := a.visitorOrLogin(w, r, back)
	if visitor == nil {
		return
	}
	next, err := a.access.ContinueRequest(r.Context(), handle, visitor.UserID)
	if err != nil {
		a.connectFailed(w, r, err)
		return
	}
	if next.Prompt == nil {
		http.Redirect(w, r, next.RedirectURL, http.StatusSeeOther)
		return
	}
	// 这一页的策略不带 form-action: 提交之后要跳去程序的回调地址, 带着它会被浏览器拦下
	a.signIn.RenderPage(w, r, http.StatusOK, allowPage, map[string]any{
		"Prompt": next.Prompt, "Visitor": visitor, "Permissions": permissionsOf(next.Prompt.Scopes),
	}, securityheaders.ConsentContentSecurityPolicy())
}

func (a *App) allowSubmit(w http.ResponseWriter, r *http.Request) {
	back := allowPath + "?" + url.Values{"request": {r.PostFormValue("request")}}.Encode()
	visitor := a.visitorOrLogin(w, r, back)
	if visitor == nil {
		return
	}
	// 只有明确点了允许才算允许
	decide := a.access.Deny
	if r.PostFormValue("decision") == "allow" {
		decide = a.access.Allow
	}
	decision, err := decide(r.Context(), r.PostFormValue("ticket"), visitor.UserID)
	switch {
	case errors.Is(err, mcpaccess.ErrPromptChanged): // 用户看过之后内容变了, 或停得太久: 重新问
		http.Redirect(w, r, back, http.StatusSeeOther)
	case err != nil:
		a.connectFailed(w, r, err)
	default:
		http.Redirect(w, r, decision.RedirectURL, http.StatusSeeOther)
	}
}

// connectFailed 连接走不下去, 也不能送回程序。
func (a *App) connectFailed(w http.ResponseWriter, r *http.Request, err error) {
	var failure *mcpaccess.RequestFailure
	switch {
	case errors.Is(err, mcpaccess.ErrInvalidHandle):
		a.signIn.RenderMessage(w, r, http.StatusBadRequest, "这次连接已经过期", "请回到程序里重新连接。", signinapp.Link{})
	case errors.As(err, &failure):
		a.requestFailed(w, r, failure)
	default:
		a.signIn.ServerError(w, r, "连接外部程序", err)
	}
}

func (a *App) requestFailed(w http.ResponseWriter, r *http.Request, f *mcpaccess.RequestFailure) {
	detail := "程序发来的请求不对, 或这里不信任它。请确认你用的是官方的程序。"
	switch f.Reason {
	case mcpaccess.ReasonProgramUnavailable:
		detail = "读不到这个程序的说明, 稍后再试。"
	case mcpaccess.ReasonInternal:
		detail = "这边出错了, 稍后再试。"
	}
	a.signIn.RenderMessage(w, r, f.Status, "连不上这个程序", detail, signinapp.Link{})
}

func (a *App) programsPage(w http.ResponseWriter, r *http.Request) {
	visitor := a.visitorOrLogin(w, r, programsPath)
	if visitor == nil {
		return
	}
	connections, err := a.access.Connections(r.Context(), visitor.UserID)
	if err != nil {
		a.signIn.ServerError(w, r, "列出已连接的程序", err)
		return
	}
	type row struct {
		Connection  mcpaccess.Connection
		Permissions []string
	}
	rows := make([]row, 0, len(connections))
	for _, c := range connections {
		rows = append(rows, row{c, permissionsOf(c.Scopes)})
	}
	a.signIn.RenderPage(w, r, http.StatusOK, programsPageTemplate, map[string]any{"Rows": rows}, securityheaders.ContentSecurityPolicy())
}

func (a *App) disconnect(w http.ResponseWriter, r *http.Request) {
	visitor := a.visitorOrLogin(w, r, programsPath)
	if visitor == nil {
		return
	}
	if err := a.access.Disconnect(r.Context(), visitor.UserID, r.PostFormValue("program")); err != nil {
		// 可能没有断干净, 而它可能已经不在列表里了: 让用户再提交一次同一张表单, 不要叫他回列表里去点
		a.logger.ErrorContext(r.Context(), "断开程序失败", "err", err)
		a.signIn.RenderMessage(w, r, http.StatusInternalServerError, "可能没有断干净", "请刷新这一页, 再断开一次。", signinapp.Link{})
		return
	}
	http.Redirect(w, r, programsPath, http.StatusSeeOther)
}
