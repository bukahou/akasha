package consent

import (
	"context"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/securityheaders"
)

//go:embed templates/*.html
var templateFS embed.FS

// Prompt 同意页要给用户看的一次授权 (协议核心从停车的请求整理出来)。
type Prompt struct {
	ClientID   string
	ClientName string
	// ClientByURL 按网址认的客户端 (client_id 是网址): ClientName 是网址的主机, 页面以它告诉
	// 用户「这是谁」; ClaimedName 是对方自称的名字, 标明未经核实
	ClientByURL bool
	ClaimedName string
	// Resource 要访问的资源地址; 空 = 只是登录 (把身份交给这个客户端)
	Resource     string
	ResourceName string
	// Scope 实际要授予的范围 (空格分隔), 原样记进同意记录
	Scope string
	// Scopes 页面上逐条列出的范围
	Scopes []ScopeInfo
	// RedirectURI 授权结果送去的回调地址
	RedirectURI string
	// LocalRedirect 回调到本机: 证明不了接收方是谁 (RFC 8252 §8.6), 页面上提醒, 也不记住
	LocalRedirect bool
	// AccountLabel 当前登录的账号 (名字 / 邮箱), 让用户核对自己是谁
	AccountLabel string
	// Subject 这次授权下应用会看到的 sub, 只进留痕日志 (不显示)
	Subject string
	// UILocales 应用带来的界面语言偏好 (ui_locales)
	UILocales string
}

// ScopeInfo 一个范围与它的说明。
type ScopeInfo struct {
	Name string
	// Description 资源登记里的说明, 键是语言标签; 身份类范围为空 (用内置文案)
	Description map[string]string
}

// OPBridge 协议核心提供给同意页的能力, 由装配方注入 (本包不依赖协议核心)。
type OPBridge struct {
	// Describe 整理停车的请求; 请求已失效 (客户端、资源被删等) 时返回错误
	Describe func(ctx context.Context, next string, userID account.UserID) (*Prompt, error)
	// Approve 用户点了允许: 签授权码并回跳 (不再问)
	// (signedInAt 是用户登录完成的时刻, 零值 = 不知道)
	Approve func(w http.ResponseWriter, r *http.Request, next string, userID account.UserID, signedInAt time.Time)
	// Deny 用户点了拒绝: 按规范回投错误
	Deny func(w http.ResponseWriter, r *http.Request, next, errCode, desc string)
}

// Lookup 「已授权的应用」页要显示的名字。查不到返回空串。
type Lookup interface {
	ClientName(ctx context.Context, clientID string) string
	ResourceName(resource string) string
	AccountLabel(ctx context.Context, userID account.UserID) string
}

// EndedAt 作废授权时写进去的过期时刻 (Unix 0 时), 不写「现在」: 兑换与续期落库时比的是它们自己开始时看的钟。写「现在」的话,
// 夹在中间的那一次 —— 看过同意还在、还没写库, 而它的钟慢一点或刚好跨过一秒 —— 会觉得凭证还没过期, 作废之后又签出一组新的,
// 而且没有同意能再把它收回来。
var EndedAt = time.Unix(0, 0).UTC()

// GrantRevoker 撤销同意时, 让这个授权签出的 refresh 与未兑换的授权码立即作废 (交来的时刻是 EndedAt)。
type GrantRevoker interface {
	ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error)
}

// Deps 页面的依赖, 由装配方注入。
type Deps struct {
	// Gate 与协议核心共用的那一半 (同意记录与同意页的凭证)
	Gate   *Gate
	Bundle *i18n.Bundle
	OP     OPBridge
	Lookup Lookup
	Grants GrantRevoker
	// PairwiseSalt 「已授权的应用」页凭证的加密密钥由它派生
	PairwiseSalt string
	// CookieSecure cookie 是否带 Secure (issuer 是 https 时)
	CookieSecure bool
	// Login 把人送去登录页的地址 (必填)
	Login LoginLinks
	// Logger 同意页与「已授权的应用」页的日志; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
	// Events 同意、拒绝、撤销的事件通知; nil = 不通知
	Events audit.Observer
}

// LoginLinks 把人送去登录页的地址。登录页归 login 包, 由装配方从它那里取来注入 (本包不依赖它)。
type LoginLinks struct {
	// Resume 带着要回到的页面去登录页 (上游认证完成后回到 next)
	Resume func(next string) string
	// InternalError 出了内部错误时回登录页的地址 (页面提示稍后重试)
	InternalError string
	// Banned 账号不可用时回登录页的地址 (页面说明原因)
	Banned string
}

const (
	consentPath = "/consent"
	// consentCookiePrefix 后面接这一次同意的编号: 同时在两个标签页授权时互不覆盖
	consentCookiePrefix = "akasha_consent_"
	// consentTTL 同意页从显示到提交的时限
	consentTTL = 5 * time.Minute
	// ticketIDBytes 同意编号的随机字节数 (进 cookie 名与地址)
	ticketIDBytes = 8
	csrfBytes     = 32
)

// 留痕日志的事件名 (固定, 便于检索)。字段里没有令牌、授权码、密钥, 也没有内部用户编号。
const (
	eventPrompted = "consent.prompted"
	eventGranted  = "consent.granted"
	eventDenied   = "consent.denied"
	eventRejected = "consent.rejected" // 凭证缺失、过期、被改动, 或防跨站令牌不对
	eventFailed   = "consent.failed"   // 停车的请求已失效, 或服务端出错
	eventRevoked  = "consent.revoked"
	// eventReprompted 页面打开之后要的范围变了, 重新显示
	eventReprompted = "consent.reprompted"
)

// consentTicket 同意页的凭证 (加密 cookie 的内容)。
type consentTicket struct {
	UserID ticketUserID `json:"u"`
	Next   string       `json:"n"`
	CSRF   string       `json:"c"`
	Exp    int64        `json:"e"`
	// ScopeChanged 用户点过允许, 而要的范围在那之前变了: 页面重新显示, 上面写明原因
	ScopeChanged bool `json:"s,omitempty"`
	// SignedInAt 用户登录完成的时刻 (Unix 秒): 签出的令牌里 auth_time 是它, 不是点「允许」的时刻。0 = 没有记 (加上这一项之前发的)
	SignedInAt int64 `json:"a,omitempty"`
}

// signedInAt 没有记时是零值。
func (t *consentTicket) signedInAt() time.Time {
	if t.SignedInAt == 0 {
		return time.Time{}
	}
	return time.Unix(t.SignedInAt, 0)
}

// Handler 同意页与「已授权的应用」页。
type Handler struct {
	deps     Deps
	pages    *i18n.Templates
	notices  *NoticePages
	store    Store
	consents *cookieJar
	account  *cookieJar
}

// log nil 时取写日志那一刻的 slog.Default() (进程换了默认 logger 也跟得上)。
func (h *Handler) log() *slog.Logger {
	if h.deps.Logger == nil {
		return slog.Default()
	}
	return h.deps.Logger
}

var (
	errMissingDeps = errors.New("同意页缺少依赖")
	// errMissingLoginLinks 没给登录页地址: 要把人送去登录页时才会发现, 所以在构造时就拒绝
	errMissingLoginLinks = errors.New("同意页缺少登录页地址 (Deps.Login 的 Resume、InternalError、Banned 都必填)")
)

func NewHandler(d Deps) (*Handler, error) {
	if d.Gate == nil || d.Bundle == nil || d.Lookup == nil || d.Grants == nil ||
		d.OP.Describe == nil || d.OP.Approve == nil || d.OP.Deny == nil {
		return nil, errMissingDeps
	}
	if d.Login.Resume == nil || d.Login.InternalError == "" || d.Login.Banned == "" {
		return nil, errMissingLoginLinks
	}
	pages, err := d.Bundle.ParseTemplates(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	notices, err := newNoticePages(d.Bundle, pages)
	if err != nil {
		return nil, err
	}
	accountSealer, err := newSealer(d.PairwiseSalt, accountCookieInfo)
	if err != nil {
		return nil, err
	}
	return &Handler{
		deps:     d,
		pages:    pages,
		notices:  notices,
		store:    d.Gate.store,
		consents: d.Gate.tickets,
		account:  &cookieJar{sealer: accountSealer, path: accountCookiePath, ttl: accountTTL, secure: d.CookieSecure},
	}, nil
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+consentPath, h.showConsent)
	mux.HandleFunc("POST "+consentPath, h.decideConsent)
	mux.HandleFunc("GET "+accountPagePath, h.showApps)
	mux.HandleFunc("POST "+accountRevokePath, h.revokeApp)
}

// showConsent 显示同意页。
func (h *Handler) showConsent(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("ticket")
	var t consentTicket
	if !validTicketID(id) {
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	if err := h.consents.read(r, consentCookiePrefix+id, &t, func() int64 { return t.Exp }); err != nil {
		h.log().InfoContext(r.Context(), "同意页凭证无效", "event", eventRejected, "reason", err.Error())
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	p, err := h.deps.OP.Describe(r.Context(), t.Next, account.UserID(t.UserID))
	if err != nil {
		h.log().WarnContext(r.Context(), "停车的授权请求已失效", "event", eventFailed, "err", err)
		h.consents.clear(w, consentCookiePrefix+id)
		h.renderMessage(w, r, http.StatusBadRequest, "consent.invalid")
		return
	}
	lang := h.deps.Bundle.Negotiate(p.UILocales, r.Header.Get("Accept-Language"))
	h.log().InfoContext(r.Context(), "显示同意页", "event", eventPrompted, "client_id", p.ClientID, "resource", p.Resource,
		"scope", p.Scope, "local_redirect", p.LocalRedirect, "subject", p.Subject)

	// 覆盖全局中间件发的那一份 (原因见 ConsentContentSecurityPolicy)
	w.Header().Set("Content-Security-Policy", securityheaders.ConsentContentSecurityPolicy())
	noStore(w)
	h.pages.Render(w, http.StatusOK, lang, "consent.html", consentPageData{
		Ticket:        id,
		CSRF:          formToken(t.CSRF, p.Scope),
		AccountLabel:  p.AccountLabel,
		ClientName:    p.ClientName,
		ClientByURL:   p.ClientByURL,
		ClaimedName:   p.ClaimedName,
		ResourceName:  p.ResourceName,
		IsResource:    p.Resource != "",
		RedirectHost:  hostOf(p.RedirectURI),
		LocalRedirect: p.LocalRedirect,
		Scopes:        scopeLines(lang, p.Scopes),
		ScopeChanged:  t.ScopeChanged,
	})
}

// decideConsent 用户点了允许或拒绝。
func (h *Handler) decideConsent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	id := r.PostForm.Get("ticket")
	var t consentTicket
	if !validTicketID(id) {
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	if err := h.consents.read(r, consentCookiePrefix+id, &t, func() int64 { return t.Exp }); err != nil {
		h.log().InfoContext(r.Context(), "同意页提交的凭证无效", "event", eventRejected, "reason", err.Error())
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	csrf, shown, ok := splitFormToken(r.PostForm.Get("csrf"), len(t.CSRF))
	if !ok || !sameToken(csrf, t.CSRF) {
		h.log().WarnContext(r.Context(), "同意页提交的防跨站令牌不对", "event", eventRejected, "reason", "csrf")
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "allow" && decision != "deny" {
		h.renderMessage(w, r, http.StatusBadRequest, "consent.expired")
		return
	}
	p, err := h.deps.OP.Describe(r.Context(), t.Next, account.UserID(t.UserID))
	if err != nil {
		h.log().WarnContext(r.Context(), "停车的授权请求已失效", "event", eventFailed, "err", err)
		h.consents.clear(w, consentCookiePrefix+id)
		h.renderMessage(w, r, http.StatusBadRequest, "consent.invalid")
		return
	}
	// 页面打开之后登记变了 (要的范围不全在页面上): 不记下没显示过的, 按新的重新显示一次。凭证留着 (时限不变), 里面记下
	// 这是重新显示的 —— 记在凭证里而不是网址里: 直接打开同一个地址的不会看到这句说明
	if decision == "allow" && shown != nil && !covers(*shown, p.Scope) {
		h.log().InfoContext(r.Context(), "页面打开之后要的范围变了, 重新显示同意页", "event", eventReprompted, "client_id", p.ClientID,
			"resource", p.Resource, "shown", *shown, "scope", p.Scope)
		t.ScopeChanged = true
		if err := h.consents.set(w, consentCookiePrefix+id, t); err != nil {
			h.log().ErrorContext(r.Context(), "重写同意页凭证失败", "event", eventFailed, "err", err)
			h.renderMessage(w, r, http.StatusInternalServerError, "common.server_error")
			return
		}
		http.Redirect(w, r, consentPath+"?ticket="+id, http.StatusSeeOther)
		return
	}
	// 让浏览器删掉这张凭证: 正常的重复提交 (双击、后退再交) 带不上它。服务端不记用过的编号,
	// 有效期 (consentTTL) 内原样重放同一张 cookie 仍会被接受 —— 只有 cookie 的持有者自己做得到,
	// 结果是多记一行同意、多签一张授权码
	h.consents.clear(w, consentCookiePrefix+id)
	if decision == "deny" {
		LogDenied(r.Context(), h.log(), h.deps.Events, account.UserID(t.UserID), p)
		// RFC 6749 §4.1.2.1: 资源所有者拒绝 → access_denied
		h.deps.OP.Deny(w, r, t.Next, "access_denied", "the user denied the request")
		return
	}
	if _, err := h.deps.Gate.Grant(r.Context(), h.log(), h.deps.Events, account.UserID(t.UserID), p); err != nil {
		// 记不下来就不签; 客户端与回调刚核对过, 照 RFC 6749 §4.1.2.1 告诉应用, 不把人留在这里
		h.deps.OP.Deny(w, r, t.Next, "server_error", "internal server error")
		return
	}
	h.deps.OP.Approve(w, r, t.Next, account.UserID(t.UserID), t.signedInAt())
}

// consentPageData 同意页模板数据。
type consentPageData struct {
	Ticket, CSRF  string
	AccountLabel  string
	ClientName    string
	ClientByURL   bool
	ClaimedName   string
	ResourceName  string
	IsResource    bool
	RedirectHost  string
	LocalRedirect bool
	Scopes        []scopeLine
	ScopeChanged  bool // 重新显示的: 写明要的范围变了
}

// scopeLine 页面上的一条范围: 说明 + 名字。
type scopeLine struct {
	Name  string
	Label string // 空 = 没有说明, 只显示名字
}

// identityScopes 身份类范围: 说明用内置文案 (键 scope.<名字>)。
var identityScopes = map[string]bool{"openid": true, "email": true, "profile": true, "offline_access": true}

func scopeLines(lang *i18n.Language, scopes []ScopeInfo) []scopeLine {
	out := make([]scopeLine, 0, len(scopes))
	for _, s := range scopes {
		line := scopeLine{Name: s.Name, Label: s.Description[lang.Tag()]}
		if line.Label == "" && identityScopes[s.Name] {
			line.Label = lang.Text("scope." + s.Name)
		}
		out = append(out, line)
	}
	return out
}

// renderMessage 提示页 (失效、出错等), 由 NoticePages 渲染。key 必须在 noticeKeys 里。
func (h *Handler) renderMessage(w http.ResponseWriter, r *http.Request, status int, key string) {
	h.notices.render(w, r, status, "", key, "")
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// validTicketID 同意编号只可能是本包生成的 hex 串 (cookie 名的一部分, 不接受别的形状)。
func validTicketID(id string) bool {
	if len(id) != ticketIDBytes*2 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !(id[i] >= '0' && id[i] <= '9' || id[i] >= 'a' && id[i] <= 'f') {
			return false
		}
	}
	return true
}

// hostOf 回调地址的主机名 (含端口), 页面上告诉用户结果会送去哪。
func hostOf(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}
