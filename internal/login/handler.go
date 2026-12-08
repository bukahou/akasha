package login

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/internal/i18n"
)

const (
	// pagePath 登录页的路径 (路由与 PageURL 共用)。
	pagePath = "/login"
	// noticePath 说明页的路径; authenticatedParam 说明页上「刚认证完、但没有应用在等」的参数
	// (路由、页面与 AuthenticatedURL 共用)
	noticePath         = "/"
	authenticatedParam = "authenticated"
)

// 登录页认得的失败原因码 (?error= 的值, 文案见 errorKeyByCode)。
const (
	// ReasonCancelled 用户在上游取消, 或上游拒绝了这个用户
	ReasonCancelled = "cancelled"
	// ReasonState 往返状态校验失败: 上下文丢了
	ReasonState = "state"
	// ReasonUpstream 与上游通信失败或它返回的东西不合法; 可重试
	ReasonUpstream = "upstream"
	// ReasonUnavailable 上游暂不可用; 稍后可重试
	ReasonUnavailable = "unavailable"
	// ReasonBanned 账号不可用
	ReasonBanned = "banned"
	// ReasonInternal 本服务内部错误
	ReasonInternal = "internal"
)

// PageURL 登录页的本站地址。next 是停车的请求 (认证完成后续跑它), reason 是失败原因码
// (页面据此显示提示); 空串的不带。
//
// 别的包要把人送来登录页时, 由装配方把这里生成的地址注入过去 (它们不依赖本包), 路径与
// 参数名因此只在这里写一次。
func PageURL(next, reason string) string {
	q := url.Values{}
	if reason != "" {
		q.Set("error", reason)
	}
	if next != "" {
		q.Set("next", next)
	}
	u := url.URL{Path: pagePath, RawQuery: q.Encode()}
	return u.String()
}

// AuthenticatedURL 说明页的本站地址, 页面上说明「身份已验证, 但没有应用在等这次登录」。
// 上游认证成功却没有 next 时去这里; 由装配方注入给联邦流程 (它不依赖本包)。
func AuthenticatedURL() string {
	u := url.URL{Path: noticePath, RawQuery: url.Values{authenticatedParam: {"1"}}.Encode()}
	return u.String()
}

// Handler 托管柜台页 —— 把用户引向某个上游 provider, 外加说明页与隐私政策。
//
// 它只做一件事: 把用户引向某个上游 provider。没有密码表单 (认证入口只有上游联邦),
// 也没有登出 (本服务不保留登录态, 自然无从登出)。
// Deps 本包需要、却不该自己知道的东西, 由装配方注入。
//
// 协议相关的判据全部经注入而非 import, 换来的是本包只依赖界面文案 (i18n) ——
// 一个不认识协议的渲染器最好推理。代价是给只有一个实现的函数做注入, 确实有仪式成分;
// federation 遇到同样需求时用的也是注入 —— 同一个问题一种解法。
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
	// StartURL 某个上游的登录入口的本站地址, next 一并带上 (必填)。路径属于联邦流程,
	// 由装配方注入, 本包不另写一份
	StartURL func(provider, next string) string
	// AuthorizedAppsURL 「已授权的应用」页的本站地址, 说明页底部链过去; 空串 = 不显示这个链接。
	// 那一页归同意那一侧, 地址由装配方注入
	AuthorizedAppsURL string
}

type Handler struct {
	render *renderer
	deps   Deps
}

var (
	errNoBundle   = errors.New("登录页缺少界面文案 (Deps.Bundle)")
	errNoStartURL = errors.New("登录页缺少上游登录入口的地址 (Deps.StartURL)")
)

func NewHandler(deps Deps) (*Handler, error) {
	if deps.Bundle == nil {
		return nil, errNoBundle
	}
	if deps.StartURL == nil {
		return nil, errNoStartURL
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
	mux.HandleFunc("GET "+noticePath+"{$}", h.showNotice)
	mux.HandleFunc("GET "+pagePath, h.showLogin)
	mux.HandleFunc("GET /privacy", h.showPrivacy)
}

// showLogin 展示上游登录入口。
//
// error 由失败时回跳带入 (原因码见 Reason*)。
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
		ErrorMsg:   safeErrorMsg(lang, r.URL.Query().Get("error")),
		Providers:  providerButtons(lang, h.deps.Providers, next, h.deps.StartURL),
		ClientName: clientName,
	})
}

// showNotice 根路径说明页。
//
// akasha 无会话, 所以这里没有"已登录"状态可展示 —— 它纯粹是个说明:
// 本服务是协议中转站, 不提供业务功能, 请从各应用发起登录。
//
// 存在的理由是给两种走错路的人一个交代: 直接访问域名的人, 以及在登录页
// 没有 next 就点了上游按钮、认证完无处可去的人 (AuthenticatedURL)。
func (h *Handler) showNotice(w http.ResponseWriter, r *http.Request) {
	h.render.renderNotice(w, h.language(r), noticePageData{
		Authenticated:     r.URL.Query().Get(authenticatedParam) == "1",
		AuthorizedAppsURL: h.deps.AuthorizedAppsURL,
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
	ReasonCancelled:   "login.error.cancelled",
	ReasonState:       "login.error.state",
	ReasonUpstream:    "login.error.upstream",
	ReasonBanned:      "login.error.banned",
	ReasonInternal:    "login.error.internal",
	ReasonUnavailable: "login.error.unavailable",
}

func safeErrorMsg(lang *i18n.Language, code string) string {
	key, ok := errorKeyByCode[code]
	if !ok {
		return "" // 未知原因码返回空串, 页面不显示错误块
	}
	return lang.Text(key)
}
