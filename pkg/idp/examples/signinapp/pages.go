package signinapp

import (
	"html/template"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/securityheaders"
)

// 应用自己的页面 (两个入口都不画页面)。页面不许被别的站点嵌进框架 (点击劫持): CSP frame-ancestors 'none'
// 与 X-Frame-Options DENY; 表单只提交到本站 (CSP form-action 'self')。

func (a *App) render(w http.ResponseWriter, r *http.Request, status int, page *template.Template, data any) {
	a.renderWith(w, r, status, page, data, securityheaders.ContentSecurityPolicy())
}

func (a *App) renderWith(w http.ResponseWriter, r *http.Request, status int, page *template.Template, data any, csp string) {
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// 写失败时浏览器拿到的是不完整的页面; 响应头已经发出, 只能记下来
	if err := page.Execute(w, data); err != nil {
		a.logger.WarnContext(r.Context(), "渲染页面失败", "page", page.Name(), "err", err)
	}
}

// message 一句说明, 可带一个链接。
type message struct {
	Title, Detail string
	LinkURL       string
	LinkText      string
}

func (a *App) renderMessage(w http.ResponseWriter, r *http.Request, status int, m message) {
	a.render(w, r, status, messagePage, m)
}

const head = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>示例应用</title>`

func page(name, body string) *template.Template {
	return template.Must(template.New(name).Parse(head + body + `</html>`))
}

var messagePage = page("message", `<h1>{{.Title}}</h1><p>{{.Detail}}</p>{{if .LinkURL}}<p><a href="{{.LinkURL}}">{{.LinkText}}</a></p>{{end}}`)

// loginPage 两个入口并排: 上面是各上游的按钮 (第三方登录入口), 下面是口令表单 (本地注册入口)。
var loginPage = page("login", `<h1>登录</h1>
{{range .Buttons}}<p><a href="{{.URL}}">用 {{.Label}} 登录</a></p>{{end}}
<form method="post" action="/login/password"><input type="hidden" name="next" value="{{.Next}}">
<p><label>用户名或邮箱 <input name="identifier" autocomplete="username" required></label></p>
<p><label>口令 <input name="password" type="password" autocomplete="current-password" required></label></p>
<p><button>用口令登录</button></p></form>
{{if .CanRegister}}<p><a href="/register">注册</a> · <a href="/recovery">忘记口令</a></p>{{end}}
{{if .Buttons}}<p>用第三方登录的账号与用口令登录的账号是两个不同的账号, 即使邮箱相同。</p>{{end}}`)

// homePage 登录了显示是哪个账号、哪一种; 没登录显示登录的入口。
var homePage = page("home", `{{if .User}}<h1>你好, {{.Display}}</h1>
<p>{{.KindLabel}}{{if .User.Email}} · {{.User.Email}}{{end}}</p>
<form method="post" action="/signout"><button>登出</button></form>
{{range .Links}}<p><a href="{{.URL}}">{{.Text}}</a></p>{{end}}
{{if .Local}}<p><a href="/account/password">改口令</a></p>{{end}}
<p><a href="/account/delete">删除这个账号</a></p>
{{else}}<h1>示例应用</h1><p><a href="/login">登录</a></p>{{end}}`)

// deletePage 注销前的确认: 写明删的是哪个账号 (第三方登录的确认页尤其要写: 用户再登录时在上游选了另一个账号,
// 登进的就是另一个账号)。
var deletePage = page("delete", `<h1>删除账号</h1>
<p>要删除的是: {{.Display}} ({{.KindLabel}}{{if .User.Email}}, {{.User.Email}}{{end}})。删了就找不回来。</p>
<form method="post" action="/account/delete"><button>确认删除</button></form>
<p><a href="/">不删了</a></p>`)

// passwordPage 改口令 (只有本地账号)。
var passwordPage = page("password", `<h1>改口令</h1>
<form method="post" action="/account/password">
<p><label>现在的口令 <input name="current" type="password" autocomplete="current-password" required></label></p>
<p><label>新口令 <input name="new_password" type="password" autocomplete="new-password" required></label></p>
<p><button>改口令</button></p></form>
<p>改完之后, 别的设备上的登录会退出, 要重新登录。</p>`)

var registerPage = page("register", `<h1>注册</h1>
<form method="post" action="/register/start">
<p><label>用户名 <input name="username" autocomplete="username" required></label></p>
<p><label>邮箱 <input name="email" type="email" autocomplete="email" required></label></p>
<p><button>发验证码</button></p></form>`)

var registerCodePage = page("register-code", `<h1>注册</h1><p>验证码已发到 {{.Email}} (如果这个邮箱能注册)。</p>
<form method="post" action="/register/complete"><input type="hidden" name="username" value="{{.Username}}"><input type="hidden" name="email" value="{{.Email}}">
<p><label>验证码 <input name="code" autocomplete="one-time-code" required></label></p>
<p><label>口令 <input name="password" type="password" autocomplete="new-password" required></label></p>
<p><button>注册</button></p></form>`)

var recoveryPage = page("recovery", `<h1>找回口令</h1>
<form method="post" action="/recovery/start">
<p><label>注册时验证过的邮箱 <input name="address" type="email" autocomplete="email" required></label></p>
<p><button>发验证码</button></p></form>
<p>用第三方登录的账号没有口令, 不能在这里找回: 直接用那个按钮登录。</p>
<p>还没设过口令的账号收不到验证码: 请联系管理员发设定码。</p>`)

var recoveryCodePage = page("recovery-code", `<h1>找回口令</h1><p>如果 {{.Address}} 是某个账号验证过的邮箱, 而且那个账号设过口令, 信已发过去: 填信里的验证码, 或直接打开信里的链接。</p>
<form method="post" action="/recovery/complete"><input type="hidden" name="address" value="{{.Address}}">
<p><label>验证码 <input name="code" autocomplete="one-time-code" required></label></p>
<p><label>新口令 <input name="new_password" type="password" autocomplete="new-password" required></label></p>
<p><button>设新口令</button></p></form>`)

// recoveryLinkPage 从信里的链接过来的: 只填新口令, 是谁由链接定。
var recoveryLinkPage = page("recovery-link", `<h1>设新口令</h1>
<form method="post" action="/recovery/link/new">
<p><label>新口令 <input name="new_password" type="password" autocomplete="new-password" required></label></p>
<p><button>设新口令</button></p></form>`)
