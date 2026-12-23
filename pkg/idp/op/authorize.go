package op

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// authorize 前信道入口。
//
// # 为什么这里【永远】跳登录页, 从不直接发 code
//
// akasha 不保留登录态 (完全无会话)。每一次 authorize 都意味着
// 重新走一遍上游认证 —— 没有"已登录用户"这种状态可查, 自然也就没有"直接发 code"
// 这条分支。
//
// 代价是放弃 SSO (从一个应用登录后再进另一个应用不会免登录), 换来的是:
//   - 应用之间彻底无关联, 与 pairwise sub 的隔离立场一致
//   - 用户随时能换上游账号 —— 中枢会话会把人静默钉死在第一次登录的那个账号上
//   - akasha 无状态, 无需登出机制, 也没有"30 天窗口"这种攻击面
//
// 实际体验损失有限: 上游 (Google) 自己有会话, 重新走一遍通常只是几百毫秒的
// 静默重定向, 不需要重新输密码。
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	// 整个请求停车时要放进 cookie (联邦往返与同意页各一个), cookie 有 4KB 上限,
	// 超长时浏览器会悄悄丢掉它, 用户在上游登录完回来才莫名失败。在入口就拒掉
	raw, q, err := authorizeParameters(r)
	if len(raw) > MaxAuthorizeQueryLength {
		h.failAuthorize(w, r, q, authErr(ErrCodeInvalidRequest, "the authorization request is too long"))
		return
	}
	if err != nil {
		h.failAuthorize(w, r, q, errMalformedQuery)
		return
	}
	a, err := h.validateAuthorizeRequest(r.Context(), q)
	if err != nil {
		h.failAuthorize(w, r, q, err)
		return
	}
	req := a.req

	// prompt=none 要求"绝不与用户交互"。akasha 不保留登录态, 静默认证永远无法满足 ——
	// 但必须按规范回 error=login_required 给 RP, 而不是把登录页显示出来:
	// SPA 常用隐藏 iframe + prompt=none 探测登录态, 显示登录页会让探测永远无结论。
	if req.RequiresSilentAuth() {
		ae := &AuthorizeError{Code: ErrCodeLoginRequired, Desc: "user interaction is required; this server keeps no login session"}
		if err := RedirectWithError(w, r, req.RedirectURI, ae, req.State, h.issuer); err != nil {
			h.log().ErrorContext(r.Context(), "回投 authorize 错误失败", "err", err, "client_id", req.ClientID)
			h.showServerError(w, r, req.UILocales)
		}
		return
	}

	// 停车: 原始请求整体作为 next 穿过登录页与上游往返, 认证完成后由
	// CompleteAuthorize 就地续跑 (不再回跳本端点 —— 无会话下那会死循环)
	next := h.mount + authorizePath + "?" + raw
	// 登录页与联邦流程只认过得了 SafeLocalNext 的断点, 过不了的会被当成不合法的 next 丢掉:
	// 用户认证完回不到应用, 应用也收不到响应。所以停车前先核一遍, 过不了就现在回投
	// (回调地址上面已经核对过)。实际会碰到的是查询串里没编码的反斜杠 (RFC 3986 要求编码)
	if !safeParkedNext(next, h.mount) {
		h.failAuthorize(w, r, q, authErr(ErrCodeInvalidRequest,
			"the authorization request cannot be resumed after sign-in; percent-encode characters such as backslash"))
		return
	}
	location, err := h.parkedLocation(r.Context(), next)
	if err != nil {
		h.returnError(w, r, a, fmt.Errorf("存停车的请求失败: %w", err))
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}

// MaxAuthorizeQueryLength /authorize 查询串的长度上限 (字节); 表单提交的, 按写成查询串之后的长度算。
//
// 停车的请求原样进 cookie: 联邦往返的签名 cookie 与同意页的加密 cookie 都要装下它
// 再加上各自的随机串与编码膨胀, 仍在浏览器单个 cookie 的 4KB 以内 (测试按这个数核对)。
// 正常的授权请求只有几百字节。
const MaxAuthorizeQueryLength = 2048

// failAuthorize 决定一个 authorize 错误是【回投给 RP】还是【直接显示】。
//
// 这个判断本身就是防开放重定向的关键: 只有当 client 确实存在、且 redirect_uri
// 确实在它的白名单里时, 才可以往那个地址跳。否则任何人都能构造一个指向自己
// 站点的 redirect_uri, 让 akasha 把用户送过去, 而地址栏全程显示可信域名。
//
// 所以次序是固定的: 先独立地把 client 与 redirect_uri 验一遍, 通过了才回投;
// 没通过就只能在本站显示 —— 那时我们无法确认目标地址属于谁。
func (h *Handler) failAuthorize(w http.ResponseWriter, r *http.Request, q url.Values, err error) {
	// 按网址认的客户端取不到说明文档或文档不合格: 它给的回调地址还不可信, 一律不回跳
	var mf *clientMetadataFailure
	if errors.As(err, &mf) {
		h.showClientMetadataFailure(w, r, q, mf.cause)
		return
	}
	ae := h.authorizeErrorOf(r.Context(), err)
	if target, ok := h.rejectionTarget(r.Context(), q, ae); ok {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	h.showAuthorizeInvalid(w, r, uiLocalesOf(q), ae)
}

// authorizeErrorOf 校验失败的原因 → 协议错误。内部错误的原文不进协议字段 (可能含非 ASCII 文字与
// 内部细节), 只进日志。
func (h *Handler) authorizeErrorOf(ctx context.Context, err error) *AuthorizeError {
	var ae *AuthorizeError
	if !errors.As(err, &ae) {
		h.log().ErrorContext(ctx, "authorize 内部错误", "err", err)
		ae = &AuthorizeError{Code: ErrCodeServerError, Desc: "internal server error"}
	}
	return ae
}

// rejectionTarget 一个 authorize 错误能不能回投: 能就返回回投的地址 (并留痕), 不能返回 false (也留痕,
// 调用方只能在本站显示)。判据见 failAuthorize。
func (h *Handler) rejectionTarget(ctx context.Context, q url.Values, ae *AuthorizeError) (string, bool) {
	// client_id 或 redirect_uri 重复出现时不知道该信哪一个, 一律不回投
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	if len(q["client_id"]) == 1 && len(q["redirect_uri"]) == 1 && clientID != "" && redirectURI != "" {
		if c, cerr := h.clients.FindByClientID(ctx, clientID); cerr == nil {
			if c.ValidateRedirectURI(redirectURI) == nil {
				// 目标可信, 按规范回投
				if target, rerr := ErrorRedirectURL(redirectURI, ae, q.Get("state"), h.issuer); rerr == nil {
					h.log().InfoContext(ctx, "回投 authorize 错误", "event", eventAuthorizeRejected, "reason", ae.Code,
						"desc", ae.Desc, "client_id", clientID, "resource", q.Get("resource"))
					return target, true
				}
			}
		}
	}
	// 目标不可信或不可用 —— 只能在本站显示
	h.log().WarnContext(ctx, "authorize 请求不合法且无法回投", "event", eventAuthorizeRejected, "reason", ae.Code,
		"desc", ae.Desc, "client_id", clientID, "resource", q.Get("resource"))
	return "", false
}

// uiLocalesOf 请求里的 ui_locales; 出现不止一次时不知道该信哪一个, 当没提供。
func uiLocalesOf(q url.Values) string {
	if len(q["ui_locales"]) != 1 {
		return ""
	}
	return q.Get("ui_locales")
}

// clientMetadataFailure 校验授权请求时, 按网址认的客户端取不到说明文档或文档不合格。
type clientMetadataFailure struct {
	cause *client.MetadataError
}

func (e *clientMetadataFailure) Error() string { return e.cause.Error() }
func (e *clientMetadataFailure) Unwrap() error { return e.cause }

// showClientMetadataFailure 在本站显示错误页 (多语言), 不回跳。暂时性的失败回 503 (稍后重试
// 可能就好), 其余 400。留痕有节制: 同一个坏网址被反复拿来时, 取文档本身已被缓存与次数上限
// 挡住, 这里的日志也不跟着刷屏。
func (h *Handler) showClientMetadataFailure(w http.ResponseWriter, r *http.Request, q url.Values, cause *client.MetadataError) {
	if suppressed, ok := h.metadataLog.Pass(); ok {
		h.log().WarnContext(r.Context(), "按网址认的客户端不可用, 授权请求在本站显示错误", "event", eventAuthorizeClientMetadata,
			"reason", cause.Reason, "transient", cause.Transient, "client_id", q.Get("client_id"),
			"resource", q.Get("resource"), "suppressed", suppressed)
	}
	status := http.StatusBadRequest
	if cause.Transient {
		status = http.StatusServiceUnavailable
	}
	h.showClientMetadataUnavailable(w, r, status, uiLocalesOf(q))
}

// CompleteAuthorize 用刚认证到的身份完成一次停车的 authorize 事务: 签 code 并回跳 RP。
//
// 由 federation 在上游回调成功后调用 (经 main 注入, 避免 federation 依赖 op)。
// next 是停车时保存的原始 "/authorize?..." 请求, 全程受签名 cookie 保护。
//
// 这里【重新校验一遍】client 与 redirect_uri: next 虽有签名保护不可篡改, 但
// 从停车到回来中间隔着整个上游往返, 期间 client 可能已被删除或改了白名单。
// 签发 code 前的最后一道关必须自己把住。
//
// 签 code 之前先过同意 (见 needsConsent): 要问就把人送去同意页, 用户允许后由同意页
// 调 ApproveAuthorize 接着签。
func (h *Handler) CompleteAuthorize(w http.ResponseWriter, r *http.Request, next string, userID account.UserID) {
	signedInAt := time.Now()
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		h.failParked(w, r, q, err)
		return
	}
	if err := h.checkHintedUser(r.Context(), a, userID); err != nil {
		h.returnError(w, r, a, err)
		return
	}
	ask, err := h.needsConsent(r.Context(), a, userID)
	if err != nil {
		h.returnError(w, r, a, fmt.Errorf("判断是否需要同意失败: %w", err))
		return
	}
	if ask {
		if err := h.consent.Ask(w, r, next, userID, signedInAt); err != nil {
			h.returnError(w, r, a, fmt.Errorf("转去同意页失败: %w", err))
		}
		return
	}
	h.issueCode(w, r, a, userID, signedInAt)
}

// ApproveAuthorize 用户在同意页点了允许: 重新校验停车的请求, 签 code 并回跳 (不再问)。
// signedInAt 是用户登录完成的时刻 (auth_time), 由同意页的凭证带过来; 零值 = 凭证里没有 (之前的版本发的), 用现在。
//
// 只给同意页用 (经 main 注入); 调它之前同意页已核对过加密凭证与防跨站令牌并记下同意。
func (h *Handler) ApproveAuthorize(w http.ResponseWriter, r *http.Request, next string, userID account.UserID, signedInAt time.Time) {
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		h.failParked(w, r, q, err)
		return
	}
	if err := h.checkHintedUser(r.Context(), a, userID); err != nil {
		h.returnError(w, r, a, err)
		return
	}
	if signedInAt.IsZero() {
		signedInAt = time.Now()
	}
	h.issueCode(w, r, a, userID, signedInAt)
}

// returnError 停车的请求核对过之后 (客户端与回调都可信) 的失败, 回投给客户端 (RFC 6749 §4.1.2.1): 内部错误是
// server_error, 原因只进日志。把人留在本站的话, 应用收不到任何响应, 用户也回不去。
// 连回投的地址都拼不出来时, 才在本站显示出错。
func (h *Handler) returnError(w http.ResponseWriter, r *http.Request, a *authorization, err error) {
	req := a.req
	ae := h.authorizeErrorOf(r.Context(), err)
	if rerr := RedirectWithError(w, r, req.RedirectURI, ae, req.State, h.issuer); rerr != nil {
		h.log().ErrorContext(r.Context(), "回投 authorize 错误失败", "err", rerr, "client_id", req.ClientID)
		h.showServerError(w, r, req.UILocales)
		return
	}
	h.log().InfoContext(r.Context(), "回投 authorize 错误", "event", eventAuthorizeRejected, "reason", ae.Code,
		"desc", ae.Desc, "client_id", req.ClientID, "resource", req.Resource)
}

// needsConsent 这次授权要不要问用户。
//
//   - 客户端标了 skip_consent (部署者自己的应用), 且是普通登录或资源的 sector 就是它自己: 不问
//   - 回调到本机: 每次都问 —— 证明不了接收方就是这个客户端, 以前同意过也不算 (RFC 8252 §8.6)
//   - prompt=consent: 每次都问 (OIDC Core §3.1.2.1)
//   - 其余: 同一人、同一客户端、同一资源同意过且范围没扩大, 就不问
//
// 没有装配同意 (ConsentGate 为 nil) 时, 需要问的授权一律报错 —— 宁可授权失败, 也不跳过同意。
func (h *Handler) needsConsent(ctx context.Context, a *authorization, userID account.UserID) (bool, error) {
	if skipsConsent(a.client, a.res) {
		return false, nil
	}
	if h.consent == nil {
		return false, errNoConsentGate
	}
	if client.IsLocalRedirect(a.req.RedirectURI) || hasPrompt(a.req.Prompt, promptConsent) {
		return true, nil
	}
	granted, err := h.consent.Granted(ctx, userID, a.req.ClientID, a.req.Resource, a.req.Scope)
	if err != nil {
		return false, err
	}
	if granted {
		h.log().InfoContext(ctx, "沿用已有的同意", "event", eventConsentReused, "client_id", a.req.ClientID, "resource", a.req.Resource)
	}
	return !granted, nil
}

// skipsConsent 标了 skip_consent 的客户端这次可以不问: 普通登录 (把身份交给它自己),
// 或者要访问的资源属于它自己 (资源的 sector 就是它的 client_id)。
//
// 申请别的应用的资源时不免问: 签出的访问令牌里是这个人在那个应用里的 sub, 免问就等于
// 不经用户同意把两个应用里的同一个人对上 —— 能这样关联的只应是用户亲手授权过的客户端。
func skipsConsent(c *client.Client, res *resource.Resource) bool {
	if !c.SkipConsent {
		return false
	}
	return res == nil || res.Sector == c.ClientID
}

// errNoConsentGate 要看同意、却没有装配同意 (HandlerDeps.Consent 为 nil)。
var errNoConsentGate = errors.New("这次授权要求同意, 但没有装配同意页")

// grantConsent 兑换授权码与续期时要不要核对同意: 与授权时同一条规则 (见 skipsConsent), 免问的返回 nil。
// 回调到本机、每次都问的客户端, 每次允许也都记下了同意, 同样按记录核对。
func (h *Handler) grantConsent(c *client.Client, res *resource.Resource) ConsentCheck {
	if skipsConsent(c, res) {
		return nil
	}
	return func(ctx context.Context, userID account.UserID, clientID, resource, scope string) (bool, error) {
		if h.consent == nil {
			return false, errNoConsentGate
		}
		return h.consent.Granted(ctx, userID, clientID, resource, scope)
	}
}

// issueCode 签授权码并回跳 RP。
func (h *Handler) issueCode(w http.ResponseWriter, r *http.Request, a *authorization, userID account.UserID, signedInAt time.Time) {
	req := a.req
	code, err := h.svc.IssueCodeAt(r.Context(), req, userID, signedInAt)
	if err != nil {
		h.returnError(w, r, a, fmt.Errorf("签发授权码失败: %w", err))
		return
	}
	h.log().InfoContext(r.Context(), "签发授权码", "client_id", req.ClientID)
	if err := RedirectWithCode(w, r, req.RedirectURI, code, req.State, h.issuer); err != nil {
		// code 已签发但送不回去 —— 它 60 秒后自然过期, 无需额外清理
		h.log().ErrorContext(r.Context(), "回跳 RP 失败", "err", err, "client_id", req.ClientID)
		h.showServerError(w, r, req.UILocales)
		return
	}
}

// DenyAuthorize 把"认证没成功"的结论按规范回投给 RP (RFC 6749 §4.1.2.1)。
//
// 由 federation 在【下游有权知道】的失败上调用 (经 main 注入)。
// 典型场景是账号被封禁: 重试没有意义, 换一个上游 provider 也照样进不去,
// 把人留在 akasha 的裸页面上只会让 RP 永远不知道发生了什么 ——
// 而应用用自己的页面告诉用户"该账号无法登录"显然更合适。
// 同意页上用户点了拒绝, 也经这里回投 access_denied。
//
// 与 CompleteAuthorize 同样【重新校验】client 与白名单: 回投的前提永远是
// "这个地址确实属于这个 client"。验不过就退回本站显示, 绝不盲跳。
func (h *Handler) DenyAuthorize(w http.ResponseWriter, r *http.Request, next, errCode, desc string) {
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		// 连 client 都验不过 —— 交给 failAuthorize 自己判断能不能回投
		h.failParked(w, r, q, err)
		return
	}
	req := a.req
	ae := &AuthorizeError{Code: errCode, Desc: desc}
	if rerr := RedirectWithError(w, r, req.RedirectURI, ae, req.State, h.issuer); rerr != nil {
		h.log().ErrorContext(r.Context(), "回投 authorize 拒绝失败", "err", rerr, "client_id", req.ClientID)
		h.showServerError(w, r, req.UILocales)
		return
	}
	h.log().InfoContext(r.Context(), "回投 authorize 拒绝", "error", errCode, "client_id", req.ClientID)
}

// parkedAuthorization 解析并重新校验停车的请求。解析失败时 q 为 nil。
func (h *Handler) parkedAuthorization(ctx context.Context, next string) (*authorization, url.Values, error) {
	u, err := url.Parse(next)
	if err != nil {
		return nil, nil, fmt.Errorf("停车的 authorize 请求解析失败: %w", err)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, q, errMalformedQuery
	}
	a, err := h.validateAuthorizeRequest(ctx, q)
	return a, q, err
}

// failParked 停车的请求已失效 (client 被删、白名单或资源登记变了): 此时用户已完成认证,
// 能回投就回投 (比白页友好); 连解析都失败的, 送回登录页报内部错误。
func (h *Handler) failParked(w http.ResponseWriter, r *http.Request, q url.Values, err error) {
	if q == nil {
		h.log().ErrorContext(r.Context(), "停车的 authorize 请求无法解析", "err", err)
		http.Redirect(w, r, h.login.InternalError, http.StatusFound)
		return
	}
	h.log().WarnContext(r.Context(), "停车的 authorize 请求已失效", "err", err)
	h.failAuthorize(w, r, q, err)
}

// ClientNameFromNext 由停车的 authorize 请求取出该 client 的展示名。
//
// 登录页拿它渲染"继续前往 xx"。这【不只是 UX】—— 让用户看见自己正在登录到
// 哪个应用是反钓鱼的一环: 攻击者诱导你点一个看似应用甲的链接, 页面上却
// 写着应用乙, 那一刻是唯一能察觉的机会。
//
// 由 op 提供并经 main 注入, 因为查客户端登记是它的事 ——
// login 是个不依赖任何内部包的渲染器, 不该为此认识数据库。
//
// 任何失败都返回空串: 名字缺了页面少一行字而已, 绝不能让登录失败。
//
// 不取说明文档: 按网址认的客户端给的是网址的主机 (对方自称的名字不在登录页上用)。
func (h *Handler) ClientNameFromNext(ctx context.Context, next string) string {
	u, err := url.Parse(next)
	if err != nil {
		return ""
	}
	clientID := u.Query().Get("client_id")
	if clientID == "" {
		return ""
	}
	c, err := h.backChannel.FindByClientID(ctx, clientID)
	if err != nil {
		return ""
	}
	return c.Name
}

// authorization 一次校验通过的授权请求, 连同它的客户端与资源登记。
type authorization struct {
	req    *AuthorizeRequest
	client *client.Client
	res    *resource.Resource // 不带资源时为 nil
	// hintSub 请求要的是哪个人 (id_token_hint 的 sub); 空 = 没有指定
	hintSub string
}

// validateAuthorizeRequest 解析并校验 authorize 参数 + client 注册状态 + 回调白名单 + 资源登记。
// authorize 入口与 CompleteAuthorize 共用它, 保证"进来时"和"发 code 前"用的是同一套判据。
func (h *Handler) validateAuthorizeRequest(ctx context.Context, q url.Values) (*authorization, error) {
	if err := h.checkOnlyResource(q); err != nil {
		return nil, err
	}
	req, err := ParseAuthorizeRequest(q)
	if err != nil {
		return nil, err
	}
	c, err := h.clients.FindByClientID(ctx, req.ClientID)
	if err != nil {
		// 按网址认的客户端取不到说明文档: 与「没登记」分开, 要在本站告诉用户 (见 failAuthorize)
		var me *client.MetadataError
		if errors.As(err, &me) {
			return nil, &clientMetadataFailure{cause: me}
		}
		// client 都不存在, 更谈不上信任它给的 redirect_uri —— 这个错误注定无法回投
		return nil, authErr(ErrCodeUnauthorizedClient, "client is not registered")
	}
	if err := c.ValidateRedirectURI(req.RedirectURI); err != nil {
		return nil, authErr(ErrCodeInvalidRequest, "redirect_uri is not registered for this client")
	}
	// 按网址认的客户端只能来要「给某个应用的授权」, 不能做普通登录: 普通登录要签 id_token、
	// 按这个客户端算一个 sub 并长期记下反查映射 —— 对谁都能来的客户端不开这条路
	if c.FromMetadataDocument && req.Resource == "" {
		return nil, authErr(ErrCodeInvalidRequest, "a client identified by a metadata document URL must request a resource")
	}
	a := &authorization{req: req, client: c}
	// 资源要登记过; 实际授予的范围按登记换算 (身份类与不认得的范围忽略, 不带时给全部)。
	// 停车之后回来时再算一遍, 用的是那时的登记 —— 期间资源被删, 这次授权就不成立
	if req.Resource != "" {
		res, err := h.resources.FindResource(req.Resource)
		if err != nil {
			return nil, authErr(ErrCodeInvalidTarget, "the requested resource is not registered")
		}
		req.Scope = res.GrantScope(req.Scope)
		a.res = res
	}
	if h.onlyResource != nil {
		return a, nil // 不签 id_token, 也就没有 id_token_hint 说的人
	}
	if a.hintSub, err = h.hintedSubject(ctx, req); err != nil {
		return nil, err
	}
	return a, nil
}
