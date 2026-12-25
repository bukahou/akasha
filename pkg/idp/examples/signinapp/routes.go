package signinapp

import (
	"cmp"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// 路由。第三方登录入口的两个端点 (出发、回调) 由它自己挂在 /auth/federation/ 下; 其余是应用的页面。
//
// 跨站请求伪造: 非安全方法的跨站请求一律拒绝 (http.CrossOriginProtection 按浏览器的 Sec-Fetch-Site / Origin 判断)。
// 口令登录与注册也要挡: 否则别的站点能让浏览器登进攻击方的账号。上游往返的登录跨站伪造由第三方登录入口挡
// (回调的 state 与这个浏览器上的往返 cookie 绑定)。
func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	a.mux = mux
	if a.social != nil {
		a.social.Register(mux)
	}
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login/password", a.passwordSignIn)
	mux.HandleFunc("GET /register", a.registerForm)
	mux.HandleFunc("POST /register/start", a.registerStart)
	mux.HandleFunc("POST /register/complete", a.registerComplete)
	mux.HandleFunc("GET /recovery", a.recoveryForm)
	mux.HandleFunc("POST /recovery/start", a.recoveryStart)
	mux.HandleFunc("POST /recovery/complete", a.recoveryComplete)
	mux.HandleFunc("GET "+recoveryLinkPath, a.openRecoveryLink)
	mux.HandleFunc("GET "+recoveryLinkNewPath, a.recoveryLinkForm)
	mux.HandleFunc("POST "+recoveryLinkNewPath, a.recoveryLinkComplete)
	mux.HandleFunc("POST /signout", a.signOut)
	mux.HandleFunc("GET /account/password", a.passwordForm)
	mux.HandleFunc("POST /account/password", a.changePassword)
	mux.HandleFunc("GET /account/delete", a.deleteConfirm)
	mux.HandleFunc("POST /account/delete", a.deleteAccount)
	return withSource(http.NewCrossOriginProtection().Handler(mux))
}

// signedIn 请求带的会话与它的账号 (按会话里记着的种类, 经那一种的适配层读)。账号读不到或不能用了 (停用、正在注销)
// 时当作没登录: 每次请求都重新读, 停用立即生效。
type signedIn struct {
	session appSession
	user    *account.User
}

func (a *App) currentUser(r *http.Request) (*signedIn, error) {
	sess, ok := a.sessions.current(r)
	if !ok {
		return nil, nil
	}
	var (
		user *account.User
		err  error
	)
	if sess.Kind == KindLocal {
		user, err = a.users.Local().GetLocalUser(r.Context(), sess.UserID)
	} else {
		user, err = a.users.Social().GetUserByID(r.Context(), sess.UserID)
	}
	if err != nil {
		return nil, err
	}
	if !user.Usable() {
		return nil, nil
	}
	return &signedIn{session: sess, user: user}, nil
}

// accountView 页面上显示的账号。
type accountView struct {
	User      *account.User
	Display   string
	KindLabel string
	// Local 本地账号 (有口令可改)
	Local bool
	Links []Link
}

// viewOf 显示名字; 没有名字时本地账号显示用户名, 第三方账号显示邮箱 (它没有用户名)。上游可以两样都不给。
func viewOf(s *signedIn) accountView {
	v := accountView{User: s.user, Display: cmp.Or(s.user.Name, s.user.Username, s.user.Email, "没有名字的账号")}
	if v.Local = s.session.Kind == KindLocal; v.Local {
		v.KindLabel = "用口令登录的账号"
	} else {
		v.KindLabel = "用 " + upstreamLabel(s.session.Upstream) + " 登录的账号"
	}
	return v
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	s, err := a.currentUser(r)
	if err != nil {
		a.serverError(w, r, "读当前账号", err)
		return
	}
	if s == nil {
		a.render(w, r, http.StatusOK, homePage, accountView{})
		return
	}
	v := viewOf(s)
	v.Links = a.cfg.HomeLinks
	a.render(w, r, http.StatusOK, homePage, v)
}

// loginButton 一个上游的按钮。
type loginButton struct{ URL, Label string }

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	var buttons []loginButton
	for _, name := range a.upstreamNames() {
		buttons = append(buttons, loginButton{URL: a.social.StartURL(name, next), Label: upstreamLabel(name)})
	}
	a.render(w, r, http.StatusOK, loginPage, map[string]any{
		"Buttons": buttons, "Next": next, "CanRegister": a.cfg.Mail != nil,
	})
}

func (a *App) signOut(w http.ResponseWriter, r *http.Request) {
	a.sessions.end(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// safeNext 登录之后回到哪里: 只认本站路径 (与第三方登录入口的默认判据相同), 否则回首页。
func safeNext(next string) string {
	if rp.DefaultSafeNext(next) {
		return next
	}
	return ""
}

func redirectNext(w http.ResponseWriter, r *http.Request, next string) {
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// upstreamLabel 按钮上的名字。
func upstreamLabel(name string) string {
	if name == "google" {
		return "Google"
	}
	return name
}

// serverError 存储出错等: 原因进日志, 页面只说出错了。
func (a *App) serverError(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.logger.ErrorContext(r.Context(), "请求失败", "step", what, "err", err)
	a.renderMessage(w, r, http.StatusInternalServerError, message{Title: "出错了", Detail: "请稍后再试。"})
}
