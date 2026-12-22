package idp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// # 内置形的入口 (SignIn.ResumeURL 非 nil 时)
//
// 一次授权在应用里的样子:
//
//	客户端 → <mount>/authorize (库校验后停车) → 302 到 SignIn.ResumeURL(句柄)
//	→ 应用的页面: 没登录先登录 (密码、上游……), 然后后端调 ContinueAuthorize(句柄, 是谁、何时登录)
//	→ 结果是一个跳转地址 (授权码或错误回到客户端), 或者要问同意 (ConsentPrompt, 应用自己画)
//	→ 用户点允许 / 拒绝 → 后端调 ApproveConsent / DenyConsent (同意凭证) → 跳转地址
//
// 这些方法不写 HTTP 响应, 只把浏览器该去的地址交回: 应用的页面可能用脚本调后端, 由应用决定 302
// 还是交给前端去跳。
//
// 信任边界: 库相信应用传来的 Authenticated —— 认出当前用户 (登录状态)、挡住跨站请求 (CSRF)、
// 挡住点击劫持 (续跑页与同意界面不许被嵌进框架: CSP frame-ancestors 'none' / X-Frame-Options DENY;
// 同意界面的 CSP 不要带 form-action: 提交之后跳去回调地址、再跳去别处的每一跳都会被它拦) 都是应用的事, 它的页面与接口要自己做好。库这边保证的是:
// 句柄只能是库签出的、没过期; 同意凭证只对签给的那个用户、那一个请求有效; 续跑前重新校验客户端、
// 回调地址、资源与用户是否可用; 交出的跳转地址是 http(s) 的绝对地址。
//
// max_age: 这次请求停车之后才登录的 (Authenticated.At 不早于停车时刻) 就算满足; 否则登录到现在不能超过
// max_age, 超了返回 ErrReauthenticate。同意凭证带着停车时刻, 在同意界面停留多久都不会因此要求重新登录。

// Authenticated 应用确认过的身份。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type Authenticated struct {
	// UserID 应用自己的用户编号 (与账号存储里的相同)
	UserID account.UserID
	// At 这个人是什么时候登录的: 写进 id_token 的 auth_time, 并按授权请求的 max_age 判断要不要
	// 重新登录。不能是零值, 也不能在将来
	At time.Time
}

// AuthorizeResult ContinueAuthorize 的结果: RedirectURL 与 Consent 恰好一个非空。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type AuthorizeResult struct {
	// RedirectURL 把浏览器送到这里 (客户端的回调地址, 带授权码或错误)
	RedirectURL string
	// Consent 要问用户: 应用显示它, 用户决定后调 ApproveConsent 或 DenyConsent
	Consent *ConsentPrompt
}

// ConsentPrompt 要给用户看的一次授权 (应用直接渲染)。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type ConsentPrompt struct {
	// Ticket 同意凭证: 用户决定后原样交回 ApproveConsent / DenyConsent。只对这个用户、这一次授权
	// 有效, 5 分钟后过期。不含用户编号
	Ticket string
	// Handle 这次授权请求的句柄 (就是交给 ContinueAuthorize 的那个)。ApproveConsent 返回 ErrPromptChanged 时,
	// 用它再调一次 ContinueAuthorize 重新问; 也可以交给 DenyAuthorize
	Handle string
	// ClientID / ClientName 要授权给谁。ClientByURL = 按网址认的客户端: ClientName 是网址的主机,
	// ClaimedName 是它自称的名字 (未经核实, 显示时要标明)
	ClientID    string
	ClientName  string
	ClientByURL bool
	ClaimedName string
	// Resource / ResourceName 要访问哪个应用接口; 空 = 只是登录 (把身份交给这个客户端)
	Resource     string
	ResourceName string
	// Scopes 逐条要给的范围与说明 (说明的键是语言标签; 身份类范围没有说明, 用应用自己的文案)
	Scopes []consent.ScopeInfo
	// RedirectURI 授权结果送去的回调地址; LocalRedirect = 回调到本机 (证明不了接收方是谁, 要提醒用户)
	RedirectURI   string
	LocalRedirect bool
	// UILocales 客户端带来的界面语言偏好 (ui_locales; 可空)
	UILocales string
}

// 内置形入口的错误 (另见 ErrInvalidHandle)。
var (
	// ErrNotEmbedded 不是内置形 (SignIn.ResumeURL 为 nil) 却调了内置形的入口
	//
	// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	ErrNotEmbedded = errors.New("身份内核不是内置形, 没有这个入口")
	// ErrReauthenticate 用户的登录时刻超出了授权请求允许的 max_age: 让用户重新登录, 再拿新的登录时刻调一次
	//
	// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	ErrReauthenticate = op.ErrReauthenticate
	// ErrPromptChanged 用户看过之后授权的内容变了 (资源登记改了范围等): 再调一次 ContinueAuthorize 重新问
	//
	// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	ErrPromptChanged = op.ErrPromptChanged
	// errBadDenial DenyAuthorize 的错误码不在允许之列, 或说明含不能进协议字段的字符
	errBadDenial = errors.New("拒绝的错误码不在允许之列, 或说明含不允许的字符 (只能是可打印 ASCII, 不含 \" 与 \\)")
)

// ParkedError 停车的授权请求不能续跑、也不能回投给客户端 (目标地址不可信)。应用在自己的页面上说明;
// Code / Desc 是给开发者看的协议错误。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type ParkedError = op.ParkedError

// ContinueAuthorize 应用确认了身份之后续跑停车的授权请求 (handle 是 ResumeURL 拿到的句柄)。
//
// 重新校验客户端、回调地址与资源; 用户不可用时回投 access_denied; 要问同意时交回 ConsentPrompt;
// 不用问 (标了免同意的客户端、同意过且范围没扩大) 就签授权码。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) ContinueAuthorize(ctx context.Context, handle string, who Authenticated) (*AuthorizeResult, error) {
	if !e.embedded {
		return nil, ErrNotEmbedded
	}
	next, parkedAt, err := e.handles.openParkedAt(handle)
	if err != nil {
		return nil, err
	}
	res, err := e.op.ResumeParked(ctx, next, who.UserID, who.At, parkedAt)
	if err != nil {
		return nil, err
	}
	if res.Consent == nil {
		target, err := httpTarget(res.RedirectURL, nil)
		if err != nil {
			return nil, err
		}
		return &AuthorizeResult{RedirectURL: target}, nil
	}
	p := res.Consent
	e.log().InfoContext(ctx, "交给应用问用户同意", "event", "consent.prompted", "client_id", p.ClientID, "resource", p.Resource,
		"scope", p.Scope, "local_redirect", p.LocalRedirect, "subject", p.Subject)
	return &AuthorizeResult{Consent: &ConsentPrompt{
		Ticket:        e.handles.sealConsent(next, who.UserID, p.Scope, parkedAt),
		Handle:        handle,
		ClientID:      p.ClientID,
		ClientName:    p.ClientName,
		ClientByURL:   p.ClientByURL,
		ClaimedName:   p.ClaimedName,
		Resource:      p.Resource,
		ResourceName:  p.ResourceName,
		Scopes:        p.Scopes,
		RedirectURI:   p.RedirectURI,
		LocalRedirect: p.LocalRedirect,
		UILocales:     p.UILocales,
	}}, nil
}

// ApproveConsent 用户在应用的同意界面上点了允许: 核对凭证是给 who 的、授权内容没变, 记下同意,
// 签授权码, 返回回调地址。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) ApproveConsent(ctx context.Context, ticket string, who Authenticated) (string, error) {
	if !e.embedded {
		return "", ErrNotEmbedded
	}
	next, scope, parkedAt, err := e.handles.openConsent(ticket, who.UserID)
	if err != nil {
		return "", err
	}
	return httpTarget(e.op.ApproveParked(ctx, next, who.UserID, who.At, parkedAt, scope, func(p *consent.Prompt) error {
		_, err := e.consent.Grant(ctx, e.log(), e.events, who.UserID, p)
		return err
	}))
}

// DenyConsent 用户在应用的同意界面上点了拒绝: 核对凭证是给 who 的, 把 access_denied 回投给客户端,
// 返回回调地址。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) DenyConsent(ctx context.Context, ticket string, who Authenticated) (string, error) {
	if !e.embedded {
		return "", ErrNotEmbedded
	}
	next, _, _, err := e.handles.openConsent(ticket, who.UserID)
	if err != nil {
		return "", err
	}
	view, err := e.op.DescribeParked(ctx, next, who.UserID)
	if err != nil {
		return "", err
	}
	if view.UserUnavailable {
		// 账号这时已不可用: 回投的说明是账号停用, 事件写明原因 (不是用户自己的决定)
		consent.LogDeniedUserUnavailable(ctx, e.log(), e.events, who.UserID, view.Prompt)
		return httpTarget(view.RedirectURL, nil)
	}
	if view.RedirectURL != "" {
		return httpTarget(view.RedirectURL, nil)
	}
	consent.LogDenied(ctx, e.log(), e.events, who.UserID, view.Prompt)
	// RFC 6749 §4.1.2.1: 资源所有者拒绝 → access_denied
	return httpTarget(e.op.DenyParked(ctx, next, op.ErrCodeAccessDenied, "the user denied the request"))
}

// DenyAuthorize 应用不让这次授权继续 (例如用户在应用里取消了登录、账号种类不许授权): 把错误回投给
// 客户端, 返回回调地址。errCode 是 OAuth / OIDC 的错误码之一 (access_denied、login_required、
// interaction_required、consent_required、account_selection_required、temporarily_unavailable、
// server_error); desc 进协议字段 error_description, 只能用可打印 ASCII (不含 " 与 \), 可空。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) DenyAuthorize(ctx context.Context, handle, errCode, desc string) (string, error) {
	if !allowedDenials[errCode] || !validDescription(desc) {
		return "", errBadDenial
	}
	next, err := e.openParked(handle)
	if err != nil {
		return "", err
	}
	return httpTarget(e.op.DenyParked(ctx, next, errCode, desc))
}

// errUnsafeRedirect 要交给应用的跳转地址不是 http(s) 的绝对地址 (客户端登记里混进了别的协议): 不交出去。
var errUnsafeRedirect = errors.New("跳转地址不是 http 或 https 的绝对地址, 不交给应用 (检查客户端登记的回调地址)")

// httpTarget 交给应用的跳转地址只能是 http(s) 的绝对地址。应用可能在前端用 location.href 跳 (入口返回地址
// 而不写 302, 就是为了这种应用): javascript: 一类的地址 302 不会执行, 前端赋值会, 在应用的源下执行。
// 库自己的客户端名单只认 https 与本机 http, 这里是给自己实现 client.Directory 的应用多挡一层。
func httpTarget(target string, err error) (string, error) {
	if err != nil || target == "" {
		return target, err
	}
	u, perr := url.Parse(target)
	if perr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errUnsafeRedirect
	}
	return target, nil
}

// allowedDenials 应用可以回投的错误码 (RFC 6749 §4.1.2.1、OIDC Core §3.1.2.6)。
var allowedDenials = map[string]bool{
	op.ErrCodeAccessDenied: true, op.ErrCodeLoginRequired: true, "interaction_required": true,
	"consent_required": true, "account_selection_required": true,
	op.ErrCodeTemporarilyUnavailable: true, op.ErrCodeServerError: true,
}

// validDescription error_description 只能用 %x20-21 / %x23-5B / %x5D-7E (RFC 6749 §4.1.2.1)。
func validDescription(desc string) bool {
	for i := 0; i < len(desc); i++ {
		c := desc[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// AuthorizedApps userID 授权过的应用 (「已授权的应用」那一页的数据, 应用自己画)。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) AuthorizedApps(ctx context.Context, userID account.UserID) ([]consent.AuthorizedApp, error) {
	return e.consent.AuthorizedApps(ctx, e.lookup, userID)
}

// RevokeAuthorization userID 收回对 (clientID, resource) 的授权 (resource 空 = 登录的授权): 同意记录写撤销
// 时刻, 这个授权签出的 refresh 与未兑换的授权码立即作废。已签出的访问令牌在有效期内仍能被离线验过。
//
// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
func (e *Engine) RevokeAuthorization(ctx context.Context, userID account.UserID, clientID, resource string) error {
	return e.consent.Revoke(ctx, e.log(), e.events, e.grants, userID, clientID, resource)
}

// openParked 核对请求句柄; 不是内置形时没有句柄。
func (e *Engine) openParked(handle string) (string, error) {
	if !e.embedded {
		return "", ErrNotEmbedded
	}
	return e.handles.openParked(handle)
}

// withParkedHandle 把应用的 UpstreamFailed 包一层: 在 Next 里认出停车请求的句柄, 填进 Handle。
// 应用没给 UpstreamFailed 时返回 nil (联邦端点改用库的提示页)。
func (e *Engine) withParkedHandle(hook func(http.ResponseWriter, *http.Request, federation.UpstreamFailure)) func(
	http.ResponseWriter, *http.Request, federation.UpstreamFailure) {
	if hook == nil {
		return nil
	}
	return func(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
		_, f.Next, _ = cutIntentNext(f.Next) // 带意图的往返的标记不交给应用
		f.Handle = e.handleIn(f.Next)
		if e.acct != nil {
			f.Intent = e.acct.intentOf(r, f.Provider)
		}
		hook(w, r, f)
	}
}

// handleIn next (应用的续跑页地址) 的查询参数里, 库签过、未过期的停车请求句柄; 没有返回空串。
// 只认签名对得上的: next 是浏览器带回来的, 里面的别的值不可信。
func (e *Engine) handleIn(next string) string {
	return handleInQuery(next, func(v string) bool {
		_, err := e.handles.openParked(v)
		return err == nil
	})
}

// handleInQuery next 的查询参数里第一个让 valid 返回 true 的值; 没有返回空串。
func handleInQuery(next string, valid func(string) bool) string {
	u, err := url.Parse(next)
	if err != nil {
		return ""
	}
	for _, values := range u.Query() {
		for _, v := range values {
			if valid(v) {
				return v
			}
		}
	}
	return ""
}
