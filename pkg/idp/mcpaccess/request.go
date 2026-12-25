package mcpaccess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/internal/sealed"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// # 一次连接怎么走
//
//	程序 → <Mount>/authorize (核对程序、回调地址、resource, 把请求存到服务端) → 302 到 RequestPage(句柄)
//	→ 应用的页面: 没登录先登录, 然后后端调 ContinueRequest(句柄, 哪个账号)
//	→ 结果是一个跳转地址 (同意过、或请求已失效, 直接回程序), 或者要给用户看的内容 (Prompt)
//	→ 用户点允许 / 拒绝 → 后端调 Allow / Deny (允许凭证) → 跳转地址
//
// 请求存在服务端、句柄只是一个随机串, 因为登录可能要绕一圈第三方: 应用把允许页的地址 (带着句柄) 放进登录往返的 cookie,
// 单个 cookie 只有 4KB, 整个请求放不下 (见 op.MaxAuthorizeQueryLength)。

// Continuation ContinueRequest 的结果: RedirectURL 与 Prompt 恰好一个非空。
type Continuation struct {
	// RedirectURL 把浏览器送到这里 (程序的回调地址, 带授权码或错误)
	RedirectURL string
	// Prompt 要问用户: 应用显示它, 用户决定后调 Allow 或 Deny
	Prompt *Prompt
}

// Prompt 要给用户看的内容 (应用自己画)。页面另要写明【现在用的是哪个账号】: 库不知道它的名字。
type Prompt struct {
	// Ticket 允许凭证: 用户决定后原样交回 Allow / Deny (放在表单的隐藏字段里)。只对这个账号、这一次请求有效; 5 分钟之后点的允许
	// 不算数, 要重新问 (ErrPromptChanged)
	Ticket string
	// Handle 这次请求的句柄 (也放进表单): Allow 返回 ErrPromptChanged 时, 用它再调一次 ContinueRequest 重新问
	Handle string
	// Program 是哪个程序
	Program Program
	// ServerName 它要访问什么 (Config.Server.Name)
	ServerName string
	// Scopes 逐条要给的权限与说明 (键是语言标签); 空 = 不分权限, 给的是全部
	Scopes []resource.Scope
	// RedirectURI 结果送去的回调地址; LocalRedirect = 回调到本机: 证明不了接收方就是这个程序 (电脑上的任何程序都能冒充),
	// 每次都要问, 页面宜多一句提醒: 只有刚刚是自己发起的才点允许
	RedirectURI   string
	LocalRedirect bool
	// UILocales 程序带来的界面语言偏好 (空格分隔, 可空)
	UILocales string
}

// 请求走不下去的原因 (RequestFailure.Reason)。
const (
	// ReasonInvalidRequest 请求本身不合规: 认不出程序、回调地址没登记……。多半是程序写错了, 或它不在信任的名单里
	ReasonInvalidRequest = "invalid_request"
	// ReasonProgramUnavailable 取不到程序的说明文件, 或内容不合格
	ReasonProgramUnavailable = "program_unavailable"
	// ReasonInternal 这边出错了
	ReasonInternal = "internal"
)

// RequestFailure 请求走不下去, 也不能送回给程序 (它的回调地址还不可信): 应用在自己的页面上说明。
// 它既交给 Config.RequestFailed, 也是 ContinueRequest、Allow、Deny 返回的错误之一。
type RequestFailure struct {
	// Reason 是 Reason* 之一
	Reason string
	// Status 宜用的 HTTP 状态码。ReasonProgramUnavailable 时 503 = 稍后重试可能就好
	Status int
	// Detail 给开发者看的 (英文 ASCII, 可空)
	Detail string
	// UILocales 程序带来的界面语言偏好 (可空)
	UILocales string
}

func (f *RequestFailure) Error() string {
	return "连接请求走不下去, 也不能送回给程序: " + f.Reason + " " + f.Detail
}

var (
	// ErrInvalidHandle 句柄或允许凭证不对: 不是这里发的、请求过期了 (Lifetimes.Request), 或允许凭证不是给这个账号的。
	// 告诉用户回到程序里重新连接
	ErrInvalidHandle = errors.New("连接请求的句柄无效或已过期")
	// ErrPromptChanged 用户看到的已经不作数: 内容变了 (权限的登记改了), 或在允许页上停了超过 5 分钟。拿 Prompt.Handle 再调一次
	// ContinueRequest 重新问
	ErrPromptChanged = op.ErrPromptChanged
	// errAccountLeft 允许刚记下, 账号却已经不能用了
	errAccountLeft = errors.New("账号在记下允许的同时停用或注销了")
	// errUnsafeRedirect 要交给应用的跳转地址不是 http(s) 的绝对地址
	errUnsafeRedirect = errors.New("跳转地址不是 http 或 https 的绝对地址, 不交给应用 (检查固定名单里的回调地址)")
)

// ContinueRequest 应用确认了当前账号是 userID 之后接着走 (handle 是 RequestPage 拿到的)。
//
// 重新核对程序、回调地址与权限。账号不能用时把 access_denied 送回程序; 同意过、还管用、权限没扩大、也不是回调到本机的,
// 直接签授权码; 其余交回要给用户看的内容。能不能认准当前账号、挡不挡得住跨站请求是应用的事 (见包说明)。
func (m *MCPAccess) ContinueRequest(ctx context.Context, handle string, userID account.UserID) (*Continuation, error) {
	if userID == "" {
		return nil, errNoUserID
	}
	next, err := m.parked(ctx, handle)
	if err != nil {
		return nil, err
	}
	res, err := m.handler.ResumeParked(ctx, next, userID)
	if err != nil {
		return nil, requestFailureOf(err)
	}
	if res.Consent == nil {
		target, err := httpTarget(res.RedirectURL, nil)
		if err != nil {
			return nil, err
		}
		return &Continuation{RedirectURL: target}, nil
	}
	p := res.Consent
	prompt := &Prompt{
		Ticket: sealed.Seal(m.ticketKey, string(userID), ticket{Handle: handle, Scope: p.Scope, At: time.Now().Unix()}), Handle: handle,
		Program: Program{ID: p.ClientID, Name: p.ClientName, ClaimedName: p.ClaimedName}, ServerName: p.ResourceName,
		RedirectURI: p.RedirectURI, LocalRedirect: p.LocalRedirect, UILocales: p.UILocales,
	}
	for _, s := range p.Scopes {
		prompt.Scopes = append(prompt.Scopes, resource.Scope{Name: s.Name, Description: s.Description})
	}
	return &Continuation{Prompt: prompt}, nil
}

// Decision Allow 与 Deny 的结果。
type Decision struct {
	// RedirectURL 把浏览器送到这里 (程序的回调地址, 带授权码或错误)
	RedirectURL string
}

// Allow 用户点了允许: 核对凭证是给 userID 的、没过期、内容没变, 记下允许, 签授权码。
func (m *MCPAccess) Allow(ctx context.Context, allowTicket string, userID account.UserID) (*Decision, error) {
	t, next, err := m.openTicket(ctx, allowTicket, userID)
	if err != nil {
		return nil, err
	}
	if !t.fresh() {
		return nil, ErrPromptChanged
	}
	target, err := m.handler.ApproveParked(ctx, next, userID, t.Scope, func(p *consent.Prompt) error {
		recording, cancel := detached(ctx) // 用户这时关掉页面, 也要记完、再看一次账号
		defer cancel()
		if _, err := m.consents.Grant(recording, m.log(), m.events, userID, p); err != nil {
			return err
		}
		return m.keepOnlyIfUsable(recording, userID, p)
	})
	if errors.Is(err, errAccountLeft) {
		return m.deny(ctx, next, userID)
	}
	return decisionOf(target, err)
}

// keepOnlyIfUsable 记下允许之后再看一次账号: 上一次核对与记下之间账号可能刚好注销, 那时注销已经删过一遍, 刚记下的这一行没有谁
// 再来删。编号以后给了别人的话, 程序再来连接就不会问那个人。不能用了就收回它。查不出来的报错, 刚记下的留着: 用户确实点了允许,
// 程序再来一次就接得上。
func (m *MCPAccess) keepOnlyIfUsable(ctx context.Context, userID account.UserID, p *consent.Prompt) error {
	usable, err := m.accounts.AccountUsable(ctx, userID)
	if err != nil || usable {
		return err
	}
	if err := m.Disconnect(ctx, userID, p.ClientID); err != nil {
		return err
	}
	return errAccountLeft
}

// Deny 用户点了拒绝: 核对凭证是给 userID 的, 把 access_denied 送回程序。在允许页上停过了 5 分钟也算数, 只要整个请求还没过期
// (Lifetimes.Request)。
func (m *MCPAccess) Deny(ctx context.Context, allowTicket string, userID account.UserID) (*Decision, error) {
	_, next, err := m.openTicket(ctx, allowTicket, userID)
	if err != nil {
		return nil, err
	}
	return m.deny(ctx, next, userID)
}

func (m *MCPAccess) deny(ctx context.Context, next string, userID account.UserID) (*Decision, error) {
	view, err := m.handler.DescribeParked(ctx, next, userID)
	if err != nil {
		return decisionOf("", err)
	}
	switch {
	case view.UserUnavailable:
		consent.LogDeniedUserUnavailable(ctx, m.log(), m.events, userID, view.Prompt)
		return decisionOf(view.RedirectURL, nil)
	case view.RedirectURL != "":
		return decisionOf(view.RedirectURL, nil)
	}
	consent.LogDenied(ctx, m.log(), m.events, userID, view.Prompt)
	return decisionOf(m.handler.DenyParked(ctx, next))
}

func decisionOf(target string, err error) (*Decision, error) {
	target, err = httpTarget(target, requestFailureOf(err))
	if err != nil {
		return nil, err
	}
	return &Decision{RedirectURL: target}, nil
}

// ticket 允许凭证的内容; 给哪个账号的算在签名里, 不写进来。
type ticket struct {
	Handle string `json:"h"`
	Scope  string `json:"s"`
	At     int64  `json:"t"`
}

// fresh 用户看到之后还没过太久。
func (t ticket) fresh() bool { return time.Now().Before(time.Unix(t.At, 0).Add(ticketTTL)) }

// openTicket 核对允许凭证是给 userID 的, 返回它与停车的请求; 过没过期由 fresh 说。
func (m *MCPAccess) openTicket(ctx context.Context, allowTicket string, userID account.UserID) (ticket, string, error) {
	var t ticket
	if userID == "" {
		return t, "", errNoUserID
	}
	if !sealed.Open(m.ticketKey, string(userID), allowTicket, &t) {
		return t, "", ErrInvalidHandle
	}
	if time.Now().Before(time.Unix(t.At, 0).Add(-time.Minute)) { // 签发时刻在将来
		return t, "", ErrInvalidHandle
	}
	next, err := m.parked(ctx, t.Handle)
	return t, next, err
}

// park 停车: 请求存到服务端, 浏览器带着句柄去应用的允许页。
func (m *MCPAccess) park(ctx context.Context, next string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	handle := hex.EncodeToString(raw)
	if err := m.records.ParkRequest(ctx, &store.ParkedRequest{
		HandleHash: op.HashOpaque(handle), Request: next, ExpiresAt: time.Now().Add(m.life.Request),
	}); err != nil {
		return "", err
	}
	return m.requestPage(handle), nil
}

// parked 按句柄取停车的请求。
func (m *MCPAccess) parked(ctx context.Context, handle string) (string, error) {
	if !op.IsOpaqueToken(handle) {
		return "", ErrInvalidHandle
	}
	r, err := m.records.FindParkedRequest(ctx, op.HashOpaque(handle))
	if err != nil {
		return "", err
	}
	if r == nil || !r.ExpiresAt.After(time.Now()) {
		return "", ErrInvalidHandle
	}
	return r.Request, nil
}

// requestFailureOf 协议核心说「不能续跑也不能回投」的, 换成 *RequestFailure; 别的错误原样返回。
func requestFailureOf(err error) error {
	var pe *op.ParkedError
	if !errors.As(err, &pe) {
		return err
	}
	if !pe.ClientMetadata {
		return &RequestFailure{Reason: ReasonInvalidRequest, Status: http.StatusBadRequest, Detail: pe.Code + ": " + pe.Desc}
	}
	status := http.StatusBadRequest
	if pe.Transient {
		status = http.StatusServiceUnavailable
	}
	return &RequestFailure{Reason: ReasonProgramUnavailable, Status: status}
}

// httpTarget 交给应用的跳转地址只能是 http(s) 的绝对地址: 应用可能在前端用 location.href 跳, javascript: 一类的地址会在应用的
// 源下执行。说明文件与库自己的名单只认 https 与本机 http, 这里是给自己实现 client.Directory 的应用多挡一层。
func httpTarget(target string, err error) (string, error) {
	if err != nil {
		return "", err
	}
	u, perr := url.Parse(target)
	if perr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errUnsafeRedirect
	}
	return target, nil
}

// noticePagesOf 协议核心要在本站显示的提示页, 交给应用画; show 为 nil 时用它自己的纯文本。
func noticePagesOf(show func(http.ResponseWriter, *http.Request, *RequestFailure)) op.NoticePages {
	if show == nil {
		return nil
	}
	return failurePages(show)
}

type failurePages func(http.ResponseWriter, *http.Request, *RequestFailure)

func (show failurePages) ClientMetadataUnavailable(w http.ResponseWriter, r *http.Request, status int, uiLocales string) {
	show(w, r, &RequestFailure{Reason: ReasonProgramUnavailable, Status: status, UILocales: uiLocales})
}

func (show failurePages) AuthorizeInvalid(w http.ResponseWriter, r *http.Request, uiLocales, detail string) {
	show(w, r, &RequestFailure{Reason: ReasonInvalidRequest, Status: http.StatusBadRequest, Detail: detail, UILocales: uiLocales})
}

func (show failurePages) ServerError(w http.ResponseWriter, r *http.Request, uiLocales string) {
	show(w, r, &RequestFailure{Reason: ReasonInternal, Status: http.StatusInternalServerError, UILocales: uiLocales})
}

// LoggedOut 这个入口没有登出端点, 走不到。
func (failurePages) LoggedOut(http.ResponseWriter, *http.Request, string) {}
