package signinapp

import (
	"context"
	"errors"
	"html/template"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 给在它上面加功能的示例用 (examples/mcpapp): 加页面、认出现在登录的是谁、用同一套外观画页面。

// Handle 加一个页面 (要在开始接请求之前)。与自己的页面一样, 跨站提交一律拒绝。
func (a *App) Handle(pattern string, page http.HandlerFunc) { a.mux.HandleFunc(pattern, page) }

// Visitor 现在登录的人。
type Visitor struct {
	UserID account.UserID
	// Display 显示的名字, KindLabel 哪一种账号 (「用口令登录的账号」等), Email 可空
	Display, KindLabel, Email string
}

// VisitorOf 这个请求是谁发的; 没登录 (或账号不能用了) 时返回 nil。
func (a *App) VisitorOf(r *http.Request) (*Visitor, error) {
	s, err := a.currentUser(r)
	if err != nil || s == nil {
		return nil, err
	}
	v := viewOf(s)
	return &Visitor{UserID: s.session.UserID, Display: v.Display, KindLabel: v.KindLabel, Email: s.user.Email}, nil
}

// Page 一个页面模板, 外观与自己的页面相同; body 是 html/template。
func Page(name, body string) *template.Template { return page(name, body) }

// RenderPage 画一个页面, csp 是它的 Content-Security-Policy (见 securityheaders)。
func (a *App) RenderPage(w http.ResponseWriter, r *http.Request, status int, page *template.Template, data any, csp string) {
	a.renderWith(w, r, status, page, data, csp)
}

// RenderMessage 一页说明; link 为零值时没有链接。
func (a *App) RenderMessage(w http.ResponseWriter, r *http.Request, status int, title, detail string, link Link) {
	a.renderMessage(w, r, status, message{Title: title, Detail: detail, LinkURL: link.URL, LinkText: link.Text})
}

// ServerError 存储出错等: 原因进日志, 页面只说出错了。
func (a *App) ServerError(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.serverError(w, r, what, err)
}

// WithSource 把请求的来源放进 ctx (自己的路由已经包过; 在外面另挂端点时用), SourceOf 取出来 (见 source.go)。
func WithSource(next http.Handler) http.Handler { return withSource(next) }

func SourceOf(ctx context.Context) string { return sourceFromContext(ctx) }

// AccountUsable 这个编号的账号 (两种都行) 现在能不能用; 不存在、停用、正在注销、第三方账号还没批准 = 不能。
func (t *UserTable) AccountUsable(ctx context.Context, id account.UserID) (bool, error) {
	kind, err := t.KindOf(ctx, id)
	if errors.Is(err, ErrNoSuchUser) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind == KindLocal {
		user, err := t.Local().GetLocalUser(ctx, id)
		return user.Usable(), err
	}
	user, err := t.Social().GetUserByID(ctx, id)
	if err != nil || !user.Usable() {
		return false, err
	}
	return t.socialApproved(ctx, id)
}
