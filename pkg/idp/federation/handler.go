package federation

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// 联邦端点的路径。路由、给上游登记的回调地址与状态 cookie 的作用域都从这里来,
// 三处不会各写各的。端点挂在路径前缀下时 (Deps.Mount), 三者都在前面加上它。
const (
	// pathPrefix 联邦端点的公共前缀, 也是状态 cookie 的默认 Path: cookie 只随联邦端点发送
	pathPrefix = "/federation/"
	// routeStart / routeCallback 挂在根下时的路由模式; {provider} 是上游名 (Register 按前缀拼出同样的形状)
	routeStart    = "GET " + pathPrefix + "{provider}/" + segmentStart
	routeCallback = "GET " + pathPrefix + "{provider}/" + segmentCallback

	segmentStart    = "start"
	segmentCallback = "callback"

	// DefaultCookiePrefix 状态 cookie 名的默认前缀, 后面接 state 的前几位: 每个往返一个 cookie,
	// 两个标签页同时登录不会互相覆盖
	DefaultCookiePrefix = "akasha_fed_"
	cookiePrefix        = DefaultCookiePrefix
)

// CallbackURL 给上游登记的回调地址: <issuer>/federation/<provider>/callback。
// 必须与在上游处登记的逐字一致。
func CallbackURL(issuer, provider string) (string, error) {
	return CallbackURLAt(issuer, "", provider)
}

// CallbackURLAt 同 CallbackURL, 端点挂在路径前缀 mount 下时: <issuer><mount>/federation/<provider>/callback。
func CallbackURLAt(issuer, mount, provider string) (string, error) {
	return url.JoinPath(issuer, mount+pathPrefix, provider, segmentCallback)
}

// StartURL 登录页上「用某个上游登录」的本站地址: /federation/<provider>/start?next=<next>。
// 登录页归 login 包, 由装配方把这个函数注入过去 (login 不依赖本包), 路径只在本包写一次。
func StartURL(provider, next string) string { return StartURLAt("", provider, next) }

// StartURLAt 同 StartURL, 端点挂在路径前缀 mount 下时: <mount>/federation/<provider>/start?next=<next>。
func StartURLAt(mount, provider, next string) string {
	u := url.URL{Path: mount + pathPrefix + provider + "/" + segmentStart, RawQuery: url.Values{"next": {next}}.Encode()}
	return u.String()
}

// CookiePath 状态 cookie 的默认 Path: 端点挂在 mount 下时是 <mount>/federation/ (cookie 只随联邦端点发送)。
func CookiePath(mount string) string { return mount + pathPrefix }

// LoginURL 登录页的本站地址: next 是停车的断点, reason 是失败原因码 (Reason*); 空串的不带。
// 登录页归 login 包, 由装配方注入 (本包不依赖它)。
type LoginURL func(next, reason string) string

// eventCallbackFailed 上游回调没有走完 (用户取消、state 校验失败、上游报错等); reason 是
// 带回登录页的原因码。state 校验失败可能是伪造的回调 (登录 CSRF), 记 Warn。
// 请求编号与来源地址由日志 handler 补上 (provider 自己的日志不带 ctx, 对不上是哪个请求)。
const eventCallbackFailed = "federation.callback_failed"

// OPBridge op 侧提供给联邦流程的能力, 由 main 注入 —— 本包因此不必依赖 op。
//
// 用结构体而非四个位置参数: 它们都是函数值, 位置传参写错顺序编译器拦不住
// (把 Complete 和 Deny 传反 = 封禁用户照样拿到 code)。
type OPBridge struct {
	// Complete 认证成功: 就地签 code 并回跳 RP
	Complete func(w http.ResponseWriter, r *http.Request, next string, userID account.UserID)
	// Deny 认证失败且【下游有权知道】: 按规范把 error 回投给 RP
	Deny func(w http.ResponseWriter, r *http.Request, next, errCode, desc string)
	// SafeNext 校验回跳目标是否为本站合法断点 (防开放重定向)
	SafeNext func(next string) bool
}

// Deps 联邦端点的依赖, 由装配方注入。
type Deps struct {
	Registry *Registry
	Accounts *account.Service
	// OP op 侧的能力 (本包不 import op; login 包同样如此 —— 两个消费者一种机制)
	OP OPBridge
	// LoginURL 失败时回登录页的地址 (必填)
	LoginURL LoginURL
	// AuthenticatedURL 认证成功、但没有任何应用在等这次登录时去的说明页地址 (必填)。
	// 说明页归 login 包, 地址由装配方从它那里取来
	AuthenticatedURL string
	// Pages 给人看的错误页 (多语言); nil 时回纯文本
	Pages Pages
	// Logger 联邦端点的日志; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
	// Mount 端点挂在哪个路径前缀下 (如 "/oauth"; 空串 = 根)
	Mount string
	// Host 内置时由应用接手上游登录的结果; nil = 库自己接着走 (OP、LoginURL、AuthenticatedURL 生效)
	Host *HostHooks
	// Events 上游登录成功与失败的事件通知; nil = 不通知
	Events audit.Observer
}

// HostHooks 内置时上游登录之后交给应用的地方。应用有自己的登录状态, 上游登录只是它登录的一种方式:
// 成功后由应用建自己的会话再把浏览器送回 next (库不续跑授权请求); 失败时由应用显示。
type HostHooks struct {
	// AfterUpstream 上游登录成功、账号可用 (与 AfterUpstreamSignIn 至少给一个)。next 是发起时带的、过了回跳判据的地址;
	// 没有时为空串
	//
	// Deprecated: 内置签发形的一部分 (不再提供); 用 AfterUpstreamSignIn。
	AfterUpstream func(w http.ResponseWriter, r *http.Request, user *account.User, next string)
	// AfterUpstreamSignIn 同 AfterUpstream, 收一次成功的上游登录的全部结果 (含上游身份; 给了它就不调 AfterUpstream)
	AfterUpstreamSignIn func(w http.ResponseWriter, r *http.Request, s UpstreamSignIn)
	// UpstreamFailed 上游登录没成功 (用户取消、状态校验失败、上游出错或暂不可用、账号不可用、
	// 本服务出错)。nil = FailedPage
	UpstreamFailed func(w http.ResponseWriter, r *http.Request, f UpstreamFailure)
	// FailedPage UpstreamFailed 为 nil 时显示的提示页 (reason 是 Reason* 之一)
	//
	// Deprecated: 内置签发形的一部分 (不再提供); 给 UpstreamFailed。
	FailedPage func(w http.ResponseWriter, r *http.Request, reason string)
	// PackNext 可选: 上游登录出发前, 把 next 换成短的形式再放进往返状态 cookie (换下来的部分可另写 cookie);
	// 回调时 UnpackNext 换回, 换回之后才交给 AfterUpstream / UpstreamFailed。浏览器对单个 cookie 有约 4KB 的
	// 上限, 内置形的 next 里带着停车请求的句柄, 原样放进状态 cookie 可能超限 (超了浏览器悄悄丢掉)。
	//
	// Deprecated: 内置签发形的一部分 (不再提供); 内置的应用用第三方登录入口 (sociallogin)。
	PackNext func(w http.ResponseWriter, provider, next string) string
	// UnpackNext 见 PackNext
	//
	// Deprecated: 内置签发形的一部分 (不再提供); 内置的应用用第三方登录入口 (sociallogin)。
	UnpackNext func(w http.ResponseWriter, r *http.Request, provider, next string) string
	// Intent 可选: 回调验完上游身份之后、裁决账号之前, 先问这次往返是不是带意图的 (绑定、上游再认证; 内置形由
	// Engine.BeginLink / BeginReauth 发起)。是 → 由它处理并写完响应, 返回 true: 库不建号、不刷新资料、不调
	// AfterUpstream; 不是 → false, 照常登录。
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	Intent func(w http.ResponseWriter, r *http.Request, provider string, id account.UpstreamIdentity, next string) bool
}

// UpstreamSignIn 一次成功的上游登录 (内置时交给应用)。以后要多交的 (上游的认证时刻与方式、上游令牌) 加字段, 不改钩子的形状。
type UpstreamSignIn struct {
	// User 账号 (已确认可用)
	User *account.User
	// Upstream 上游名 (OIDCUpstream.Name)
	Upstream string
	// Identity 上游给的身份: Provider 是身份键 (OIDCUpstream.IdentityKey), Email 只是上游的说法
	Identity account.UpstreamIdentity
	// Created 这次登录新建了账号 (第一次用这个上游身份登录)。同一个新身份并发登录时, 只有建号的那一次为 true, 其余复用它建好的
	// 账号、为 false。只适合提示与通知, 不能当「还没批准」的依据 (做法见 sociallogin 的包注释「批不批准」)
	Created bool
	// At 库核完这次回调、裁决完账号的时刻 (UTC)。应用把它记进自己的会话; 要「刚登录过」的操作 (第三方登录入口的注销)
	// 交回它
	At time.Time
	// Next 发起时带的、过了回跳判据的地址; 没有时为空串
	Next string
}

// UpstreamFailure 一次没成功的上游登录。
type UpstreamFailure struct {
	// Provider 上游名
	Provider string
	// Reason 原因码, Reason* 之一
	Reason string
	// Next 发起时带的 next (还拿得到时; 上下文丢了为空串)
	Next string
	// Handle 这次登录是为了一次停车的授权请求时, 那个请求的句柄 (库在 Next 的查询参数里认出自己签过的、
	// 未过期的句柄; ResumeURL 把句柄放在查询参数里时才认得出)。非空时应用可以直接调
	// Engine.DenyAuthorize(ctx, Handle, …) 把拒绝回投给客户端; 空 = 不是为了授权, 或句柄已过期
	//
	// Deprecated: 内置签发形的一部分 (不再提供); 内置的应用用第三方登录入口 (sociallogin)。
	Handle string
	// Intent 这次往返的意图: IntentLink (绑定)、IntentReauth (上游再认证); 空 = 普通的上游登录
	// (或意图已认不出: 状态丢了、不是同一个用户)
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	Intent string
}

// 带意图的往返 (内置形的 Engine.BeginLink / BeginReauth)。
const (
	// IntentLink 把上游身份绑到已登录的账号
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	IntentLink = "link"
	// IntentReauth 已登录的用户经上游再认证一次 (近期认证)
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	IntentReauth = "reauth"
)

// Pages 联邦端点给人看的错误页 (浏览器顶级导航到这里), 由装配方注入 (本包不依赖页面的实现)。
type Pages interface {
	// UnknownProvider 不认识的上游名, 404
	UnknownProvider(w http.ResponseWriter, r *http.Request)
	// ServerError 服务器出错且回不了登录页, 500。uiLocales 可空
	ServerError(w http.ResponseWriter, r *http.Request, uiLocales string)
}

// Handler 联邦端点: 送用户去上游, 把回来的人交给 op 换成授权码。
//
// akasha 无会话, 所以这里【不建立任何登录态】——
// 认证结果直接用于完成本次 authorize, 用完即弃。下一次登录重走一遍上游。
type Handler struct {
	registry *Registry
	accounts *account.Service
	op       OPBridge
	// loginURL 失败时回登录页的地址
	loginURL LoginURL
	// authenticatedURL 认证成功但没有 next 时去的说明页
	authenticatedURL string
	pages            Pages
	logger           *slog.Logger
	mount            string
	host             *HostHooks
	events           audit.Observer
}

// log nil 时取写日志那一刻的 slog.Default() (进程换了默认 logger 也跟得上)。
func (h *Handler) log() *slog.Logger {
	if h.logger == nil {
		return slog.Default()
	}
	return h.logger
}

// errMissingLinks 没给登录页或说明页的地址: 要用到时才会发现, 所以在构造时就拒绝。
var errMissingLinks = errors.New("联邦端点缺少登录页或说明页的地址 (Deps.LoginURL、Deps.AuthenticatedURL 都必填)")

// errMissingHostHooks 内置时没给上游登录成功之后的去处, 或失败时既没有应用的处理也没有提示页。
var errMissingHostHooks = errors.New("联邦端点缺少应用的处理 (HostHooks.AfterUpstream 与 AfterUpstreamSignIn 至少一个, UpstreamFailed 与 FailedPage 至少一个)")

func NewHandler(d Deps) (*Handler, error) {
	if d.Host != nil {
		if (d.Host.AfterUpstream == nil && d.Host.AfterUpstreamSignIn == nil) || (d.Host.UpstreamFailed == nil && d.Host.FailedPage == nil) {
			return nil, errMissingHostHooks
		}
	} else if d.LoginURL == nil || d.AuthenticatedURL == "" {
		return nil, errMissingLinks
	}
	return &Handler{registry: d.Registry, accounts: d.Accounts, op: d.OP, loginURL: d.LoginURL,
		authenticatedURL: d.AuthenticatedURL, pages: d.Pages, logger: d.Logger, mount: d.Mount,
		host: d.Host, events: d.Events}, nil
}

// Register 挂上两个端点: <mount>/federation/{provider}/start 与 …/callback ({provider} 是上游名)。
func (h *Handler) Register(mux *http.ServeMux) {
	prefix := h.mount + pathPrefix
	mux.HandleFunc("GET "+prefix+"{provider}/"+segmentStart, h.start)
	mux.HandleFunc("GET "+prefix+"{provider}/"+segmentCallback, h.callback)
}

// start 前信道出发: 让上游 provider 保管 state/nonce/next, 然后把用户送去上游。
func (h *Handler) start(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := h.registry.Lookup(name)
	if err != nil {
		h.showUnknownProvider(w, r)
		return
	}

	// next 是停车的 authorize 断点。只放行本站合法断点 —— 否则攻击者可构造
	// /federation/google/start?next=https://evil.com, 用户在 akasha 正常登录后
	// 被送去钓鱼站, 而地址栏全程显示的是可信域名 (开放重定向)。
	next := r.URL.Query().Get("next")
	if !h.op.SafeNext(next) {
		next = ""
	}

	stored := next
	if h.host != nil && h.host.PackNext != nil {
		stored = h.host.PackNext(w, name, next)
	}
	authURL, err := provider.Begin(w, stored)
	if errors.Is(err, ErrUpstreamUnavailable) {
		// 上游还没准备好 (例如还没取到它的发现文档): 回登录页说明, next 留着, 稍后可直接重试
		h.log().WarnContext(r.Context(), "上游暂不可用, 登录入口回到登录页", "provider", name)
		h.fail(w, r, name, ReasonUnavailable, next)
		return
	}
	if err != nil {
		h.log().ErrorContext(r.Context(), "生成联邦流程状态失败", "err", err, "provider", name)
		h.showServerError(w, r)
		return
	}
	h.log().InfoContext(r.Context(), "联邦登录开始", "provider", name)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// callback 上游回来: 校验 state → 换身份断言 → 裁决账号 → 就地续跑停车的 authorize。
func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := h.registry.Lookup(name)
	if err != nil {
		h.showUnknownProvider(w, r)
		return
	}

	// 校验与换票由 provider 完成 (state 先于 code: CSRF 防线在任何有副作用的操作之前)。
	// 失败时带回登录页的 next 是 provider 还拿得到的那个:
	//   - 用户在上游取消、上游报错、缺 code、换票失败: 拿得到 —— 用户重试或改选另一个
	//     上游后仍能回到原应用
	//   - state 校验失败: 拿不到 —— 上下文本身就丢了, 不知道用户原本要去哪个 RP
	upstream, next, err := provider.Complete(w, r)
	if err != nil {
		var f *CallbackFailure
		if !errors.As(err, &f) {
			h.log().ErrorContext(r.Context(), "上游回调失败", "err", err, "provider", name)
			h.fail(w, r, name, ReasonUpstream, "")
			return
		}
		level := slog.LevelInfo
		if f.Reason == ReasonState || f.Reason == ReasonUnavailable {
			level = slog.LevelWarn
		}
		h.log().Log(r.Context(), level, "上游回调没有走完, 回到登录页", "event", eventCallbackFailed,
			"provider", name, "reason", f.Reason)
		h.fail(w, r, name, f.Reason, f.Next)
		return
	}

	// 带意图的往返 (绑定、上游再认证) 交给应用的那一侧处理: 不建号、不刷新资料、不建会话
	if h.host != nil && h.host.Intent != nil && h.host.Intent(w, r, name, upstream, next) {
		return
	}

	// 身份权威裁决: 命中已关联身份即登录, 否则建号。account 不认亲、无 provider 分支
	user, created, err := h.accounts.SignInWithUpstream(r.Context(), upstream)
	if errors.Is(err, account.ErrProfileUnavailable) {
		// 上游那边临时取不到资料: 与换票失败同一种结果, 用户再登录一次就好
		h.log().WarnContext(r.Context(), "新的上游身份没取全资料, 先不建号", "event", eventCallbackFailed,
			"provider", name, "reason", ReasonUpstream)
		h.fail(w, r, name, ReasonUpstream, next)
		return
	}
	if err != nil {
		if errors.Is(err, account.ErrUserBanned) || errors.Is(err, account.ErrNotAdmitted) {
			reason := ReasonBanned
			if errors.Is(err, account.ErrNotAdmitted) {
				reason = ReasonNotAdmitted
			}
			if h.host != nil {
				h.fail(w, r, name, reason, next)
				return
			}
			h.notifyFailed(r, name, reason)
			// 封禁是【下游有权知道】的结论: 重试没有意义, 换个 provider 也进不去。
			// 按规范回投 access_denied, 让下游用自己的页面向用户解释 ——
			// 把人留在 akasha 的裸页面上, RP 永远不知道发生了什么。
			if next != "" {
				// 说明进协议字段 error_description: 只用 ASCII 可打印字符 (RFC 6749 §4.1.2.1)
				desc := "the account is disabled"
				if errors.Is(err, account.ErrNotAdmitted) {
					desc = "the account is not permitted to sign in"
				}
				h.op.Deny(w, r, next, "access_denied", desc)
				return
			}
			h.failBack(w, r, ReasonBanned, "")
			return
		}
		h.log().ErrorContext(r.Context(), "裁决上游身份失败", "err", err, "provider", name)
		h.fail(w, r, name, ReasonInternal, next)
		return
	}

	h.log().InfoContext(r.Context(), "上游认证成功", "provider", name)
	audit.Notify(r.Context(), h.logger, h.events, audit.Event{Kind: audit.UpstreamSignedIn, Provider: name,
		UserID: user.ID, Created: created})

	// 内置: 应用建自己的登录状态, 再把浏览器送回 next (库不在这里续跑授权请求)
	if h.host != nil {
		if h.host.AfterUpstreamSignIn != nil {
			h.host.AfterUpstreamSignIn(w, r, UpstreamSignIn{User: user, Upstream: name, Identity: upstream, Created: created,
				At: time.Now().UTC(), Next: h.unpackNext(w, r, name, next)})
			return
		}
		h.host.AfterUpstream(w, r, user, h.unpackNext(w, r, name, next))
		return
	}

	// 无 next = 用户直接访问登录页点了上游按钮, 没有任何应用在等这次认证。
	// 无会话设计下这种认证没有归宿 (它不产生登录态), 只能告知用户从应用发起。
	if next == "" {
		http.Redirect(w, r, h.authenticatedURL, http.StatusFound)
		return
	}
	// 就地完成停车的 authorize: 签 code 并回跳 RP。
	// 【不回跳 /authorize】—— 无会话下那里查不到人, 会再次弹去登录页形成死循环。
	h.op.Complete(w, r, next, user.ID)
}

// showUnknownProvider 不认识的上游名; 没注入页面时回纯文本。
func (h *Handler) showUnknownProvider(w http.ResponseWriter, r *http.Request) {
	if h.pages == nil {
		http.Error(w, "unsupported sign-in method", http.StatusNotFound)
		return
	}
	h.pages.UnknownProvider(w, r)
}

// showServerError 服务器出错; 没注入页面时回纯文本。
func (h *Handler) showServerError(w http.ResponseWriter, r *http.Request) {
	if h.pages == nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	h.pages.ServerError(w, r, "")
}

// fail 上游登录没成功: 发事件; 内置时交给应用 (或显示提示页), 否则回登录页 (见 failBack)。
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, provider, reason, next string) {
	h.notifyFailed(r, provider, reason)
	if h.host == nil {
		h.failBack(w, r, reason, next)
		return
	}
	if h.host.UpstreamFailed != nil {
		h.host.UpstreamFailed(w, r, UpstreamFailure{Provider: provider, Reason: reason, Next: h.unpackNext(w, r, provider, next)})
		return
	}
	h.host.FailedPage(w, r, reason)
}

// unpackNext 内置形: 把 PackNext 换短的 next 换回来 (没给 UnpackNext 时原样)。
func (h *Handler) unpackNext(w http.ResponseWriter, r *http.Request, provider, next string) string {
	if h.host == nil || h.host.UnpackNext == nil || next == "" {
		return next
	}
	return h.host.UnpackNext(w, r, provider, next)
}

// notifyFailed 发「上游登录没成功」的事件。
func (h *Handler) notifyFailed(r *http.Request, provider, reason string) {
	audit.Notify(r.Context(), h.logger, h.events, audit.Event{Kind: audit.UpstreamFailed, Provider: provider, Reason: reason})
}

// failBack 联邦失败时回到登录页, 而不是甩一个白底黑字的错误页给用户。
//
// 只传【原因码】不传文案: 文案由 login 包按白名单映射。若把 message 直接放进
// query, 攻击者就能构造 /login?error=<任意文案> 借可信域名伪造提示
// (例如"账号异常, 请致电 XXX 解锁")。
// next 一并带回 (若还拿得到): 用户重试或改选另一个上游后仍能回到原应用。
func (h *Handler) failBack(w http.ResponseWriter, r *http.Request, reason, next string) {
	failBack(w, r, h.loginURL, reason, next)
}

func failBack(w http.ResponseWriter, r *http.Request, loginURL LoginURL, reason, next string) {
	http.Redirect(w, r, loginURL(next, reason), http.StatusFound)
}

// CombineBridges 把几类停车事务合成一个 OPBridge: 每个 next 交给第一个认领它
// (SafeNext 为真) 的那一类。loginURL 给没人认领时回登录页用。
//
// 上游认证之后要去的地方不止一种 (停车的授权请求、「已授权的应用」页), 各自认自己的
// next。合成后的 SafeNext 是「有人认领」; 都不认领的 next 在 start 时就被清掉, 其余
// 两个函数拿不到它 —— 万一拿到了, 回登录页报内部错误, 不盲跳。
func CombineBridges(loginURL LoginURL, bridges ...OPBridge) OPBridge {
	owner := func(next string) *OPBridge {
		for i := range bridges {
			if bridges[i].SafeNext(next) {
				return &bridges[i]
			}
		}
		return nil
	}
	return OPBridge{
		SafeNext: func(next string) bool { return owner(next) != nil },
		Complete: func(w http.ResponseWriter, r *http.Request, next string, userID account.UserID) {
			if b := owner(next); b != nil {
				b.Complete(w, r, next, userID)
				return
			}
			failBack(w, r, loginURL, ReasonInternal, "")
		},
		Deny: func(w http.ResponseWriter, r *http.Request, next, errCode, desc string) {
			if b := owner(next); b != nil {
				b.Deny(w, r, next, errCode, desc)
				return
			}
			failBack(w, r, loginURL, ReasonInternal, "")
		},
	}
}
