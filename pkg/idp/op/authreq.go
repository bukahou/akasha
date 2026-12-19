package op

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// AuthorizeRequest /authorize 的已解析参数。
// "停车"机制: 整个原始 query 以 next= 形式穿过登录页与上游往返,
// 认证完成后由 CompleteAuthorize 就地续跑 — 无需停车表, 断点在 URL 里。
type AuthorizeRequest struct {
	ClientID      string
	RedirectURI   string
	Scope         string
	State         string
	Nonce         string
	CodeChallenge string
	// Prompt 空 / "none" / "login" / "consent" / "select_account" (可空格分隔多值)。
	// 每次授权本就重新走一遍上游, login 与 select_account 照常受理; 上游会不会要求用户
	// 重新输入凭据由上游决定, 所以发现文档不声明 login
	Prompt string
	// UILocales 应用希望的界面语言, 空格分隔、按偏好排序 (OIDC Core §3.1.2.1)
	UILocales string
	// Resource 要访问的资源 (RFC 8707), 空 = 普通登录。
	//
	// 带它的请求是「外部程序代用户调某个应用的接口」: 不要求 openid、不签 id_token,
	// 访问令牌的 aud 是这个资源。Scope 经资源登记换算成实际授予的范围
	// (见 Handler.validateAuthorizeRequest)。
	Resource string
}

// AuthorizeError 可回投给 RP 的 authorize 错误 (RFC 6749 §4.1.2.1)。
//
// 规范要求: 只要 client_id 与 redirect_uri 【已验证有效】, 错误就必须 302 回
// redirect_uri 并带 error 与原样 state, 而不是在 OP 上直接显示 —— 否则 RP 永远
// 不知道发生了什么, 用户停在一个陌生域名的白页上。
type AuthorizeError struct {
	Code string // RFC 定义的错误码, 会作为 error 参数回投
	Desc string // 补充说明, 会作为 error_description 回投: 只用 ASCII 可打印字符
}

func (e *AuthorizeError) Error() string { return e.Desc }

// RFC 6749 §4.1.2.1 / OIDC Core §3.1.2.6 的错误码。
const (
	ErrCodeInvalidRequest      = "invalid_request"
	ErrCodeUnsupportedRespType = "unsupported_response_type"
	ErrCodeInvalidScope        = "invalid_scope"
	ErrCodeLoginRequired       = "login_required"
	ErrCodeServerError         = "server_error"
	ErrCodeUnauthorizedClient  = "unauthorized_client"
	ErrCodeAccessDenied        = "access_denied"
	ErrCodeRequestNotSupported = "request_not_supported"
	ErrCodeRequestURINotSupp   = "request_uri_not_supported"
	// ErrCodeTemporarilyUnavailable 暂时过载。/token 与 /revoke 超出限流时也用它 (见 WriteRateLimited)
	ErrCodeTemporarilyUnavailable = "temporarily_unavailable"
	// ErrCodeInvalidTarget 资源没登记、一次要了不止一个资源, 或兑换与刷新时与授权时不一致 (RFC 8707 §2)
	ErrCodeInvalidTarget = "invalid_target"
	promptNone           = "none"
	promptSelectAccount  = "select_account"
	promptConsent        = "consent"
)

func authErr(code, desc string) error { return &AuthorizeError{Code: code, Desc: desc} }

// authorizeParams /authorize 认得的参数。每个最多出现一次 (RFC 6749 §3.1)。
// login_hint 是 OIDC 定义的参数, 本服务不用它, 但同样不许重复。
var authorizeParams = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "prompt", "login_hint", "request", "request_uri",
	"ui_locales",
}

// repeatedParam 找出出现了不止一次的参数 (RFC 6749 §3.1 / §3.2: 请求参数不得重复)。
// 只查 names 里列的参数: 不认识的参数按规范忽略, 重复与否也不管。
func repeatedParam(values url.Values, names []string) (string, bool) {
	for _, name := range names {
		if len(values[name]) > 1 {
			return name, true
		}
	}
	return "", false
}

// s256ChallengeLen S256 的 code_challenge = BASE64URL(SHA-256(verifier)), 固定 43 个字符 (RFC 7636 §4.2)。
const s256ChallengeLen = 43

// isS256Challenge code_challenge 是否是 S256 的形状: 43 个 base64url 字符。
// 畸形的 challenge 永远匹配不上任何 verifier, 在入口就拒掉, 不等到兑换时才失败。
func isS256Challenge(c string) bool {
	if len(c) != s256ChallengeLen {
		return false
	}
	for i := 0; i < len(c); i++ {
		b := c[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

// ParseAuthorizeRequest 解析并做与 client 无关的结构校验。
//
// 返回的 error 若为 *AuthorizeError, 调用方应在确认 redirect_uri 可信后回投给 RP。
// 说明文字会进 error_description, 只用 ASCII 可打印字符 (RFC 6749 §4.1.2.1)。
func ParseAuthorizeRequest(q url.Values) (*AuthorizeRequest, error) {
	if name, repeated := repeatedParam(q, authorizeParams); repeated {
		return nil, authErr(ErrCodeInvalidRequest, "parameter "+name+" must not be repeated")
	}
	// RFC 8707 允许一次要多个资源; 本服务一次授权只给一个 (签出的令牌只能用在一个应用),
	// 多个时回 invalid_target 而不是 invalid_request: 请求本身合规, 只是这个目标给不了
	if len(q["resource"]) > 1 {
		return nil, authErr(ErrCodeInvalidTarget, "only one resource may be requested per authorization")
	}
	// 不支持请求对象 (OIDC Core §6.1 / §6.2): 用了就明确拒绝, 不能静默忽略 ——
	// 忽略的话, RP 以为放在请求对象里的参数生效了。空值等同未提供 (RFC 6749 §3.1)。
	if q.Get("request") != "" {
		return nil, authErr(ErrCodeRequestNotSupported, "the request parameter is not supported")
	}
	if q.Get("request_uri") != "" {
		return nil, authErr(ErrCodeRequestURINotSupp, "the request_uri parameter is not supported")
	}
	if q.Get("response_type") != "code" {
		return nil, authErr(ErrCodeUnsupportedRespType, "response_type must be code")
	}
	// 第一方策略: PKCE 一律强制 (机密客户端也带, 防前信道 code 截获)
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		return nil, authErr(ErrCodeInvalidRequest, "PKCE is required: code_challenge with code_challenge_method=S256")
	}
	if !isS256Challenge(q.Get("code_challenge")) {
		return nil, authErr(ErrCodeInvalidRequest, "code_challenge must be 43 base64url characters")
	}
	req := &AuthorizeRequest{
		ClientID:      q.Get("client_id"),
		RedirectURI:   q.Get("redirect_uri"),
		Scope:         q.Get("scope"),
		State:         q.Get("state"),
		Nonce:         q.Get("nonce"),
		CodeChallenge: q.Get("code_challenge"),
		Prompt:        q.Get("prompt"),
		UILocales:     q.Get("ui_locales"),
		Resource:      q.Get("resource"),
	}
	if req.ClientID == "" || req.RedirectURI == "" {
		return nil, authErr(ErrCodeInvalidRequest, "client_id and redirect_uri are required")
	}
	// 带资源的请求不是 OIDC 登录: 不要求 openid, 范围由资源登记换算 (那需要查登记, 不在这里)
	if req.Resource != "" {
		return req, nil
	}
	if req.Scope == "" {
		req.Scope = "openid email profile"
	}
	// OIDC 请求必须含 openid scope; 没有它这就不是一个 OIDC 请求
	if !hasScope(req.Scope, "openid") {
		return nil, authErr(ErrCodeInvalidScope, "scope must include openid")
	}
	// 普通登录的 scope 原样落进授权记录; 超过列宽的在这里就拒绝, 不等到写库才失败。
	// 带资源的请求实际授予的范围由资源登记换算, 登记时已按同一个上限校验过
	if len(req.Scope) > resource.MaxScopeLength {
		return nil, authErr(ErrCodeInvalidScope, "scope is too long")
	}
	return req, nil
}

// RequiresSilentAuth 请求方要求"不得与用户交互"(prompt=none)。
//
// akasha 无会话, 因此静默认证【永远无法满足】—— 但规范要求此时回
// error=login_required 给 RP, 而不是把登录页展示出来。SPA 常用隐藏 iframe +
// prompt=none 探测登录态, 展示登录页会让探测永远等不到结论。
func (r *AuthorizeRequest) RequiresSilentAuth() bool {
	return hasPrompt(r.Prompt, promptNone)
}

// hasPrompt prompt 是空格分隔的多值列表 (OIDC Core §3.1.2.1)。
func hasPrompt(prompt, want string) bool {
	for _, p := range strings.Fields(prompt) {
		if p == want {
			return true
		}
	}
	return false
}

func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

// UILocalesFromNext 从停车的 "/authorize?..." 请求中取出 ui_locales (页面挑语言用)。
//
// 与 SafeLocalNext 同一模式: 托管页需要它, 但不该为此依赖 op 的类型, 由 main 注入。
// 解析失败返回空串: 语言偏好是辅助信息, 坏了当没提供。
func UILocalesFromNext(next string) string {
	u, err := url.Parse(next)
	if err != nil {
		return ""
	}
	return u.Query().Get("ui_locales")
}

// RedirectWithError 把错误回投给 RP (RFC 6749 §4.1.2.1)。
//
// ⚠️ 调用前【必须】已经确认 redirect_uri 属于该 client 的白名单。
// 次序反了就是开放重定向漏洞: 任何人都能构造一个指向自己站点的 redirect_uri,
// 让 akasha 把用户送过去 —— 而地址栏全程显示的是可信域名。
//
// issuer 作为 iss 参数带上 (RFC 9207), 与成功的回跳一样。
func RedirectWithError(w http.ResponseWriter, r *http.Request, redirectURI string, ae *AuthorizeError, state, issuer string) error {
	target, err := ErrorRedirectURL(redirectURI, ae, state, issuer)
	if err != nil {
		return err
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// ErrorRedirectURL RedirectWithError 跳去的地址: 回调地址带上 error、error_description、state 与 iss。
func ErrorRedirectURL(redirectURI string, ae *AuthorizeError, state, issuer string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", fmt.Errorf("redirect_uri 解析失败: %w", err)
	}
	q := u.Query()
	q.Set("error", ae.Code)
	if ae.Desc != "" {
		q.Set("error_description", ae.Desc)
	}
	// state 必须原样回传 —— RP 靠它把这次响应和自己发起的请求对上
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", issuer)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SafeLocalNext 登录后要续跑的断点必须是本站的 /authorize 请求 (防开放重定向)。
//
// 先解析再判, 不比字符串开头: 先过 rp.DefaultSafeNext 的判据 (不含控制字符与
// 反斜杠、是本站绝对路径、解析后没有 scheme 与 host), 再要求原样的路径正好是
// /authorize、带查询串、不带片段。停车时的断点是 "/authorize?" 加原请求的查询串,
// 浏览器不会把片段发给服务端, 所以合法的断点都满足这几条。
func SafeLocalNext(next string) bool { return safeParkedNext(next, "") }

// SafeLocalNextAt 同 SafeLocalNext, 端点挂在路径前缀 mount 下时 (见 HandlerDeps.Mount): 断点的路径是
// mount + /authorize。
func SafeLocalNextAt(mount string) func(next string) bool {
	return func(next string) bool { return safeParkedNext(next, mount) }
}

func safeParkedNext(next, mount string) bool {
	if !rp.DefaultSafeNext(next) || strings.Contains(next, "#") {
		return false
	}
	u, err := url.Parse(next)
	if err != nil {
		return false
	}
	return u.EscapedPath() == mount+authorizePath && u.RawQuery != ""
}

// RedirectWithCode 把 code(+state) 送回 RP 回调 (前信道, 只带非机密)。
//
// redirectURI 已过白名单精确匹配, 值来自部署者写进客户端名单的配置 ——
// 但"可信来源"不等于"格式合法": 一个手滑写坏的白名单值会让 url.Parse 返回 nil,
// 紧接着的 u.Query() 就是 nil 解引用 panic, 整个 IdP 随之崩溃。
// 触发概率低而代价是全线不可用, 所以这里必须把 error 收上来。
//
// iss (RFC 9207): 告诉客户端这个响应来自哪个授权服务器。同时接了几个授权服务器的
// 客户端靠它识破「把别处的授权码混进来」(mix-up 攻击); 不认它的客户端按 RFC 6749
// 忽略不认识的参数, 不受影响。
func RedirectWithCode(w http.ResponseWriter, r *http.Request, redirectURI, code, state, issuer string) error {
	target, err := CodeRedirectURL(redirectURI, code, state, issuer)
	if err != nil {
		return err
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// CodeRedirectURL RedirectWithCode 跳去的地址: 回调地址带上 code、state 与 iss。
func CodeRedirectURL(redirectURI, code, state, issuer string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", fmt.Errorf("redirect_uri 解析失败: %w", err)
	}
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", issuer)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
