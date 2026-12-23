package idp

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// LinkResult 绑定往返成功 (交给 SignIn.AfterLink)。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
type LinkResult struct {
	UserID account.UserID
	// Upstream 上游名 (OIDCUpstream.Name)
	Upstream string
	// Identity 上游给的身份: Provider 是身份键 (OIDCUpstream.IdentityKey), Email 只是上游的说法 (不能当已验证的用)
	Identity account.UpstreamIdentity
	// Added 这次新绑上的; false = 本来就绑在这个账号上 (什么都没写)
	Added bool
	// Next 发起时给的 next (过了 SafeNext; 没有为空串)
	Next string
}

// ReauthResult 上游再认证成功: 回来的上游身份确认属于这个账号 (交给 SignIn.AfterReauth)。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
type ReauthResult struct {
	UserID   account.UserID
	Upstream string
	Identity account.UpstreamIdentity
	// At 这次上游认证完成的时刻 (回调到达时)
	At time.Time
	// Next 发起时给的 next
	Next string
}

// BeginLink 给已登录的 who 绑一个上游身份: 在 w 上种往返的状态 cookie, 返回上游授权页的地址 (应用 302 过去,
// 或交给前端跳)。上游回调之后库按绑定的规则处理 (已属别的账号 → 失败, 不合并; 已属本账号 → 成功), 成功交给
// SignIn.AfterLink, 失败交给 SignIn.UpstreamFailed (Intent = federation.IntentLink)。绑定往返不建号、不建会话、不改资料。
//
// ⚠️ 只在应用已认证、已防跨站请求伪造的后端请求 (如带 CSRF 令牌的 POST) 里调, 在【这个请求的响应】上种 cookie:
// 一个能直接打开的绑定链接会被用来把受害者的上游身份绑到攻击者的账号上。同理, 应用自己建会话的提交要挡登录 CSRF:
// 受害者被登进攻击者的账号之后自己点「绑定」, 绑上的也是攻击者的账号; 绑定成功的页面宜写明绑到了哪个账号。
//
// 要近期认证: who.At 到现在不超过 SignIn.ReauthWindow, 否则 ErrReauthenticate。账号不可用 → ErrAccountDisabled;
// 没开绑定 (SignIn.AfterLink、Config.Identities) → ErrNotConfigured; 托管形 → ErrNotEmbedded。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
func (e *Engine) BeginLink(w http.ResponseWriter, r *http.Request, provider string, who Authenticated, next string) (string, error) {
	return e.beginIntent(w, r, federation.IntentLink, provider, who, next)
}

// BeginReauth 已登录的 who 经上游再认证一次 (近期认证的一种方式): 与 BeginLink 同一套往返。回调核对回来的上游身份
// 属于这个账号, 交给 SignIn.AfterReauth (应用自己记下再认证的时刻); 不属于 → UpstreamFailed
// (原因 wrong_identity)。不要求 who 是近期登录的 (这一趟就是为了补上它)。
//
// 多数上游不会真的让用户重输凭据 (只证明上游的会话还在): 注销这类操作, 应用页面要再加一步明确的确认。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
func (e *Engine) BeginReauth(w http.ResponseWriter, r *http.Request, provider string, who Authenticated, next string) (string, error) {
	return e.beginIntent(w, r, federation.IntentReauth, provider, who, next)
}

func (e *Engine) beginIntent(w http.ResponseWriter, r *http.Request, kind, provider string, who Authenticated, next string) (string, error) {
	a := e.acct
	if a == nil {
		return "", ErrNotEmbedded
	}
	if err := a.intentReady(kind); err != nil {
		return "", err
	}
	p, ok := a.providers[provider]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownUpstream, provider)
	}
	check := a.recent
	if kind == federation.IntentReauth {
		check = a.signedIn
	}
	if err := check(who); err != nil {
		return "", err
	}
	if _, err := a.usableUser(r.Context(), who.UserID); err != nil {
		return "", err
	}
	if !e.safeNext(next) {
		next = ""
	}
	// 「这一趟带意图」签进 rp 的状态 (回调时与意图 cookie 互相核对)
	authURL, err := p.Begin(w, markIntentNext(kind, next))
	if err != nil {
		return "", err
	}
	state, err := stateOf(authURL)
	if err != nil {
		return "", err
	}
	if err := a.intents.set(w, provider, state, kind, who.UserID); err != nil {
		return "", err
	}
	a.log().InfoContext(r.Context(), "带意图的上游往返开始", "event", eventIntentStarted, "provider", provider, "intent", kind)
	return authURL, nil
}

// intentReady 这种意图要的钩子都在 (发起时、回调时各核对一次: 两次之间配置可能换过)。
func (a *accountSide) intentReady(kind string) error {
	switch {
	case a.signIn.SessionUser == nil:
		return fmt.Errorf("%w: 绑定与上游再认证要 SignIn.SessionUser", ErrNotConfigured)
	case kind == federation.IntentLink && (a.signIn.AfterLink == nil || a.identities == nil):
		return fmt.Errorf("%w: 绑定要 SignIn.AfterLink 与 Config.Identities", ErrNotConfigured)
	case kind == federation.IntentReauth && a.signIn.AfterReauth == nil:
		return fmt.Errorf("%w: 上游再认证要 SignIn.AfterReauth", ErrNotConfigured)
	case kind != federation.IntentLink && kind != federation.IntentReauth:
		return fmt.Errorf("%w: 不认识的意图 %q", ErrNotConfigured, kind)
	}
	return nil
}

// handleIntent 上游回调验完身份之后 (federation 的 HostHooks.Intent): 这次往返带意图就处理并写完响应, 返回 true。
// rawNext 是 rp 交回的 next (带意图的往返有标记, 见 markIntentNext)。
func (a *accountSide) handleIntent(w http.ResponseWriter, r *http.Request, provider string, id account.UpstreamIdentity, rawNext string) bool {
	markedKind, next, marked := cutIntentNext(rawNext)
	state := r.URL.Query().Get("state")
	value, hasCookie := a.intents.take(w, r, provider, state)
	if !marked && !hasCookie {
		return false // 普通的上游登录
	}
	ctx := r.Context()
	fail := func(kind, reason string, userID account.UserID, detail string) bool {
		a.failed(w, r, federation.UpstreamFailure{Provider: provider, Reason: reason, Next: next, Intent: kind}, userID, detail)
		return true
	}
	if !marked || !hasCookie {
		// 状态说这一趟带意图而意图 cookie 不在 (丢了), 或反过来: 不退化成普通的上游登录
		detail := "intent_cookie_missing"
		if !marked {
			detail = "intent_not_marked"
		}
		a.log().WarnContext(ctx, "带意图的往返状态不全, 拒绝", "event", eventIntentRejected, "provider", provider, "reason", detail)
		return fail("", federation.ReasonSessionMismatch, "", detail)
	}
	if a.signIn.SessionUser == nil {
		// 发起之后配置换过 (去掉了 SessionUser): 认不出现在是谁
		return fail("", federation.ReasonInternal, "", "带意图的往返要 SignIn.SessionUser")
	}
	userID, signedIn := a.signIn.SessionUser(r)
	if !signedIn {
		a.log().WarnContext(ctx, "带意图的往返回来时没有应用的会话, 拒绝", "event", eventIntentRejected, "provider", provider, "reason", "no_session")
		return fail("", federation.ReasonSessionMismatch, "", "no_session")
	}
	kind, err := a.intents.open(value, userID, state, provider)
	if err != nil || kind != markedKind {
		// 不是发起时的那个用户、不是这次往返、被改过或过期, 或与状态里签的意图不同: 意图本身也就不可信 (Intent 留空)
		a.log().WarnContext(ctx, "带意图的往返核对不上, 拒绝", "event", eventIntentRejected, "provider", provider, "reason", "signature")
		return fail("", federation.ReasonSessionMismatch, "", "signature")
	}
	if err := a.intentReady(kind); err != nil {
		// 发起之后配置换过 (去掉了这种意图要的钩子): 按失败交给应用, 不调空的钩子
		return fail(kind, federation.ReasonInternal, userID, err.Error())
	}
	if _, err := a.usableUser(ctx, userID); err != nil {
		reason := federation.ReasonBanned
		if !errors.Is(err, ErrAccountDisabled) {
			reason = federation.ReasonInternal
		}
		return fail(kind, reason, userID, err.Error())
	}
	if kind == federation.IntentReauth {
		return a.completeReauth(w, r, provider, id, next, userID, fail)
	}
	added, err := account.LinkIdentity(ctx, a.identities, userID, account.FederatedIdentity{
		Provider: id.Provider, Subject: id.Subject, Email: id.Email, CreatedAt: a.now(),
	})
	switch {
	case errors.Is(err, account.ErrIdentityTaken):
		return fail(kind, federation.ReasonIdentityTaken, userID, "")
	case err != nil:
		return fail(kind, federation.ReasonInternal, userID, err.Error())
	}
	if added {
		a.emit(ctx, audit.Event{Kind: audit.IdentityLinked, UserID: userID, Provider: id.Provider})
	}
	a.signIn.AfterLink(w, r, LinkResult{UserID: userID, Upstream: provider, Identity: id, Added: added, Next: next})
	return true
}

// completeReauth 上游再认证: 回来的上游身份要绑在这个账号上。
func (a *accountSide) completeReauth(w http.ResponseWriter, r *http.Request, provider string, id account.UpstreamIdentity, next string,
	userID account.UserID, fail func(kind, reason string, userID account.UserID, detail string) bool) bool {
	fi, err := account.FindIdentity(r.Context(), a.store, id.Provider, id.Subject)
	switch {
	case err != nil:
		return fail(federation.IntentReauth, federation.ReasonInternal, userID, err.Error())
	case fi == nil || fi.UserID != userID:
		return fail(federation.IntentReauth, federation.ReasonWrongIdentity, userID, "")
	}
	a.signIn.AfterReauth(w, r, ReauthResult{UserID: userID, Upstream: provider, Identity: id, At: a.now(), Next: next})
	return true
}

// intentOf 上游登录失败时 (用户取消、上游报错、状态丢了), 认出这次往返的意图: 意图 cookie 在, 且用现在登录的
// 用户核对得上。认不出为空串 (不清掉 cookie: 用户可能重试)。
func (a *accountSide) intentOf(r *http.Request, provider string) string {
	state := r.URL.Query().Get("state")
	value, ok := a.intents.peek(r, provider, state)
	if !ok || a.signIn.SessionUser == nil {
		return ""
	}
	userID, signedIn := a.signIn.SessionUser(r)
	if !signedIn {
		return ""
	}
	kind, err := a.intents.open(value, userID, state, provider)
	if err != nil {
		return ""
	}
	return kind
}
