package login

import (
	"context"
	"errors"
	"net/http"

	"github.com/bukahou/akasha/internal/i18n"
)

// Handler 托管柜台页 —— 把用户引向某个上游 provider, 外加说明页与隐私政策。
//
// 它只做一件事: 把用户引向某个上游 provider。没有密码表单 (2026-08-09 无密码定案),
// 也没有登出 (2026-08-16 无会话定案 —— 没有登录态自然无从登出)。
// Deps 本包需要、却不该自己知道的东西, 由装配方注入。
//
// 协议相关的判据全部经注入而非 import, 换来的是本包只依赖界面文案 (i18n) ——
// 一个不认识协议的渲染器最好推理。代价是给只有一个实现的函数做注入,
// 确实有仪式成分; 但 login → op 那条依赖曾真实存在过 (2026-08-18 移除),
// 而 federation 遇到同样需求时用的就是注入 —— 同一个问题一种解法。
type Deps struct {
	// Bundle 界面文案与语言协商
	Bundle *i18n.Bundle
	// Providers 上游名列表, 仅用于渲染按钮 (本包不与 federation 包耦合)
	Providers []string
	// SafeNext 校验回跳目标是否为本站合法断点 (判据属于 op, 它认得自己的端点)
	SafeNext func(next string) bool
	// ClientName 由停车的请求取出目标应用的展示名, 用于渲染"继续前往 xx"。
	// 拿不到就返回空串, 页面少一行字, 绝不能让登录失败。
	ClientName func(ctx context.Context, next string) string
	// UILocales 由停车的请求取出应用希望的界面语言 (OIDC 的 ui_locales); 没有返回空串
	UILocales func(next string) string
}

type Handler struct {
	render *renderer
	deps   Deps
}

var errNoBundle = errors.New("登录页缺少界面文案 (Deps.Bundle)")

func NewHandler(deps Deps) (*Handler, error) {
	if deps.Bundle == nil {
		return nil, errNoBundle
	}
	rd, err := newRenderer(deps.Bundle)
	if err != nil {
		return nil, err
	}
	return &Handler{render: rd, deps: deps}, nil
}

func (h *Handler) Register(mux *http.ServeMux) {
	// "GET /{$}" 只匹配根路径本身; 写成 "GET /" 会变成兜底路由,
	// 把所有未注册路径 (含拼错的端点) 都吞进来, 掩盖 404
	mux.HandleFunc("GET /{$}", h.showNotice)
	mux.HandleFunc("GET /login", h.showLogin)
	mux.HandleFunc("GET /privacy", h.showPrivacy)
}

// showLogin 展示上游登录入口。
//
// error 由联邦回调失败时回跳带入 (见 federation.failBack)。
// next 是停车的 authorize 断点 —— 没有它, 这次登录就没有归宿 (见 showNotice)。
func (h *Handler) showLogin(w http.ResponseWriter, r *http.Request) {
	next := h.sanitizeNext(r.URL.Query().Get("next"))
	// 只在 next 合法时才查名字 —— 拿一个没过白名单的 next 去反查, 等于让
	// 任意构造的 client_id 都能触发一次数据库查询
	var clientName, uiLocales string
	if next != "" && h.deps.ClientName != nil {
		clientName = h.deps.ClientName(r.Context(), next)
	}
	if next != "" && h.deps.UILocales != nil {
		uiLocales = h.deps.UILocales(next)
	}
	lang := h.deps.Bundle.Negotiate(uiLocales, r.Header.Get("Accept-Language"))
	h.render.renderLogin(w, lang, http.StatusOK, loginPageData{
		Next:       next,
		ErrorMsg:   safeErrorMsg(lang, r.URL.Query().Get("error")),
		Providers:  providerButtons(lang, h.deps.Providers),
		ClientName: clientName,
	})
}

// showNotice 根路径说明页。
//
// akasha 无会话, 所以这里没有"已登录"状态可展示 —— 它纯粹是个说明:
// 本服务是协议中转站, 不提供业务功能, 请从各应用发起登录。
//
// 存在的理由是给两种走错路的人一个交代: 直接访问域名的人, 以及在登录页
// 没有 next 就点了上游按钮、认证完无处可去的人 (?authenticated=1)。
func (h *Handler) showNotice(w http.ResponseWriter, r *http.Request) {
	h.render.renderNotice(w, h.language(r), noticePageData{
		Authenticated: r.URL.Query().Get("authenticated") == "1",
	})
}

// showPrivacy 隐私政策页。
//
// 存在的理由是 Google 的发布要求: 同意屏幕从「测试」改为「正式版」时,
// 品牌页必须填一个已授权网域下的隐私政策链接。内容是纯静态说明, 不读任何状态。
func (h *Handler) showPrivacy(w http.ResponseWriter, r *http.Request) {
	h.render.renderPrivacy(w, h.language(r))
}

// language 没有停车请求的页面: 按浏览器语言挑, 认不出用默认语言。
func (h *Handler) language(r *http.Request) *i18n.Language {
	return h.deps.Bundle.Negotiate("", r.Header.Get("Accept-Language"))
}

// sanitizeNext 只放行本站合法断点 (防开放重定向); 其余一律清空。
func (h *Handler) sanitizeNext(next string) string {
	if h.deps.SafeNext(next) {
		return next
	}
	return ""
}

// 联邦失败的原因码 → 文案的键。
//
// 只认白名单里的原因码, 不直接回显 query 参数 —— 否则攻击者可构造
// /login?error=<任意文案> 伪造提示 (例如"请致电 XXX 解锁账号"), 借可信域名行骗。
var errorKeyByCode = map[string]string{
	"cancelled": "login.error.cancelled",
	"state":     "login.error.state",
	"upstream":  "login.error.upstream",
	"banned":    "login.error.banned",
	"internal":  "login.error.internal",
	// 上游暂不可用 (例如启动时还没取到它的发现文档)
	"unavailable": "login.error.unavailable",
}

func safeErrorMsg(lang *i18n.Language, code string) string {
	key, ok := errorKeyByCode[code]
	if !ok {
		return "" // 未知原因码返回空串, 页面不显示错误块
	}
	return lang.Text(key)
}
