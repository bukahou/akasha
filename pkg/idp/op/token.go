package op

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// tokenParams /token 读取的参数。每个最多出现一次 (RFC 6749 §3.2)。
// resource 另算: 出现多次时是 invalid_target (见 tokenResource)。
var tokenParams = []string{
	"grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "client_id", "client_secret",
	"scope",
}

// token 后信道: client 认证 → code 兑换 / refresh 滚动。
//
// 错误响应按 RFC 6749 §5.2: error_description 只用 ASCII 可打印字符 (英文),
// 且与成功响应一样带 Cache-Control: no-store。
func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "request body is not a valid form")
		return
	}
	if name, repeated := repeatedParam(r.PostForm, tokenParams); repeated {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "parameter "+name+" must not be repeated")
		return
	}

	clientID, clientSecret, err := clientCredentials(r)
	if err != nil {
		var re *InvalidRequestError
		if errors.As(err, &re) {
			writeTokenError(w, http.StatusBadRequest, "invalid_request", re.Desc)
			return
		}
		writeInvalidClient(w)
		return
	}
	c, ok := h.authenticateClient(w, r, clientID, clientSecret)
	if !ok {
		return
	}
	res, desc := h.tokenResource(r.PostForm)
	if desc != "" {
		h.log().InfoContext(r.Context(), "token 请求的资源被拒", "event", eventTokenRejected, "client_id", c.ClientID, "reason", desc)
		writeTokenError(w, http.StatusBadRequest, ErrCodeInvalidTarget, desc)
		return
	}

	var ts *TokenSet
	switch grantType := r.PostFormValue("grant_type"); grantType {
	case "authorization_code":
		ts, err = h.svc.ExchangeCode(r.Context(),
			c.ClientID,
			r.PostFormValue("code"),
			r.PostFormValue("code_verifier"),
			r.PostFormValue("redirect_uri"),
			res,
			h.grantConsent(c, res),
		)
	case "refresh_token":
		ts, err = h.svc.RefreshTokens(r.Context(), c.ClientID, r.PostFormValue("refresh_token"), r.PostFormValue("scope"), res, h.grantConsent(c, res))
	case "":
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "missing required parameter: grant_type")
		return
	default:
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		return
	}

	if err != nil {
		if code, desc, ok := grantErrorResponse(err); ok {
			if code == ErrCodeInvalidTarget {
				h.log().InfoContext(r.Context(), "token 请求的资源与授权不一致", "event", eventTokenRejected, "client_id", c.ClientID, "reason", desc)
			}
			writeTokenError(w, http.StatusBadRequest, code, desc)
			return
		}
		// 只有真正的服务端故障才配 500 —— 分错了会让 RP 把"用户被封禁"当成
		// akasha 宕机去重试, 而不是引导用户重新登录。
		h.log().ErrorContext(r.Context(), "token 签发失败", "err", err, "client_id", c.ClientID)
		writeTokenError(w, http.StatusInternalServerError, "server_error", "internal server error")
		return
	}
	h.log().InfoContext(r.Context(), "签发 token", "client_id", c.ClientID)
	audit.Notify(r.Context(), h.logger, h.events, audit.Event{Kind: audit.TokenIssued, UserID: ts.issued.userID,
		ClientID: ts.issued.clientID, Resource: ts.issued.resource, Scope: ts.issued.scope, Grant: r.PostFormValue("grant_type")})
	// RFC 6749 §5.1 REQUIRED: token 响应装着凭证, 绝不能被任何中间层缓存。
	// (对比 /jwks 那边发的是 public max-age —— 公钥本就该被缓存, 两者刚好相反)
	setNoStore(w)
	writeJSON(w, http.StatusOK, ts)
}

// tokenResource /token 请求里的 resource (RFC 8707 §2.2): 没带返回 nil。
// desc 非空表示要回 invalid_target, 内容进 error_description。
//
// 带了的必须登记过。与授权时是否一致由 Service 在消费凭证之前核对 ——
// 授权时带了资源、换令牌时没带, 同样不一致。
func (h *Handler) tokenResource(form url.Values) (res *resource.Resource, desc string) {
	if len(form["resource"]) > 1 {
		return nil, "only one resource may be requested"
	}
	uri := form.Get("resource")
	if uri == "" {
		return nil, ""
	}
	res, err := h.resources.FindResource(uri)
	if err != nil {
		return nil, "the requested resource is not registered"
	}
	return res, ""
}

// grantErrors 兑换与刷新中"请求方的错" → RFC 6749 §5.2 的错误码与说明。
// 表外的错误一律当服务端故障 (500)。
//
// 重放与无效用同一句说明: 对外不透露"我们识别出了重放" —— 那等于给攻击者反馈,
// 帮他判断哪张票是真的 (重放已在存储层触发连坐撤销并记了安全事件日志)。
// 授权码不属于这个 client 时也用这一句, 不向别的 client 确认这张码存在。
var grantErrors = []struct {
	err  error
	code string
	desc string
}{
	{ErrPKCEMalformed, "invalid_request", "code_verifier must be 43 to 128 characters of ALPHA / DIGIT / - . _ ~"},
	{ErrCodeInvalid, "invalid_grant", "authorization code is invalid, expired, or already used"},
	{ErrCodeReplayed, "invalid_grant", "authorization code is invalid, expired, or already used"},
	{ErrRedirectURIMismatch, "invalid_grant", "redirect_uri does not match the authorization request"},
	{ErrPKCEMismatch, "invalid_grant", "code_verifier does not match the code_challenge"},
	{ErrRefreshInvalid, "invalid_grant", "refresh token is invalid, expired, or already used"},
	{ErrRefreshReplayed, "invalid_grant", "refresh token is invalid, expired, or already used"},
	{errCodeConsentWithdrawn, "invalid_grant", "authorization code is invalid, expired, or already used"},
	{ErrConsentWithdrawn, "invalid_grant", "refresh token is invalid, expired, or already used"},
	{ErrScopeExceeded, ErrCodeInvalidScope, "the requested scope exceeds the scope originally granted"},
	{ErrUserUnavailable, "invalid_grant", "the user account is not available"},
	{ErrRefreshExpired, "invalid_grant", "refresh token has reached its maximum lifetime; sign in again"},
	{ErrResourceMismatch, ErrCodeInvalidTarget, "resource does not match the authorization grant"},
}

// grantErrorResponse 把兑换与刷新返回的错误映射成协议错误; ok=false 表示服务端故障。
func grantErrorResponse(err error) (code, desc string, ok bool) {
	var missing *MissingParameterError
	if errors.As(err, &missing) {
		return "invalid_request", "missing required parameter: " + missing.Name, true
	}
	for _, e := range grantErrors {
		if errors.Is(err, e.err) {
			return e.code, e.desc, true
		}
	}
	return "", "", false
}

// clientCredentials 取出请求里的 client 凭证 (RFC 6749 §2.3.1)。
//
//   - Basic 认证的用户名与密码先按 application/x-www-form-urlencoded 解码 ——
//     规范要求客户端编码后再放进 Basic, 不解码就比不上含特殊字符的 secret
//   - 同时用 Basic 与表单里的 client_secret = 一个请求用了两种认证方式, 拒绝 (§2.3)
//   - Basic 之外表单里又带了 client_id 时, 两者必须相同
//
// 返回 *InvalidRequestError 表示请求不合规 (400); 其余错误表示认证失败 (401)。
func clientCredentials(r *http.Request) (clientID, clientSecret string, err error) {
	formID, formSecret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	user, pass, basic := r.BasicAuth()
	if !basic {
		return formID, formSecret, nil
	}
	if formSecret != "" {
		return "", "", &InvalidRequestError{Desc: "client authentication must use only one method"}
	}
	clientID, idErr := url.QueryUnescape(user)
	clientSecret, secretErr := url.QueryUnescape(pass)
	if idErr != nil || secretErr != nil {
		return "", "", errors.New("Basic 认证的凭证不是合法的表单编码")
	}
	if formID != "" && formID != clientID {
		return "", "", &InvalidRequestError{Desc: "client_id in the body does not match the authenticated client"}
	}
	return clientID, clientSecret, nil
}

// authenticateClient 后信道 client 认证 (/token、/revoke): 找到登记 → 按 client_id 限流 →
// 核对 secret。写出了响应 (认证失败或超限) 时返回 false。
//
// 限流排在核对 secret 之前: 核对可能是一次故意算得慢的 bcrypt, 而 client_id 是公开的,
// 谁都能拿它来刷。超限之后这个 client 的请求一律先回 429, 不再做哈希比对, 直到配额补回 ——
// 拿不准哪个请求是正当的, 所以正当的请求也一起被限, 阈值要按这个 client 的正常峰值放宽。
// 没登记的 client_id 直接回 invalid_client: 不做哈希比对, 也不进限流表 —— 它可以随便编,
// 进表只会把表撑大 (这类请求由按来源地址的限流管)。
//
// 用不取说明文档的客户端登记 (backChannel): 按网址认的客户端在这里只按可信前缀认
// (见 clientmeta.Directory.Offline) —— 换令牌要核对的都在授权码与 refresh 里。它们不进
// 按 client_id 的限流表: 落在前缀下的网址可以随便编, 进表只会把表撑大; 它们是公开客户端,
// 没有可被放大的 secret 核对, 查库的量由按来源地址的限流管。
func (h *Handler) authenticateClient(w http.ResponseWriter, r *http.Request, clientID, clientSecret string) (*client.Client, bool) {
	c, err := h.backChannel.FindByClientID(r.Context(), clientID)
	if err != nil {
		writeInvalidClient(w)
		return nil, false
	}
	if h.clientLimiter != nil && !c.FromMetadataDocument {
		if quota := h.clientLimiter.Take(r.Context(), c.ClientID); !quota.Allowed {
			WriteRateLimited(w, quota.RetryAfter)
			return nil, false
		}
	}
	if err := c.VerifySecret(clientSecret); err != nil {
		writeInvalidClient(w)
		return nil, false
	}
	return c, true
}

// WriteRateLimited 超出限流: 429 + Retry-After, 响应体与 /token 的其余错误同形
// (RFC 6749 §5.2 的 JSON, 不缓存)。/token 与 /revoke 的按来源地址限流也用它回应。
//
// 错误码: §5.2 没有为限流定义错误码; temporarily_unavailable 是 OAuth 已登记的错误码里
// 意思最接近的一个 ("暂时过载", RFC 6749 §4.1.2.1)。客户端按 429 与 Retry-After 退避。
func WriteRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Retry-After", ratelimit.RetryAfterHeader(retryAfter))
	writeTokenError(w, http.StatusTooManyRequests, ErrCodeTemporarilyUnavailable, "too many requests; retry later")
}

// writeInvalidClient client 认证失败。RFC 6749 §5.2: 回 401 时必须带 WWW-Authenticate,
// 方案与客户端可用的一致 (本服务支持 Basic)。
func writeInvalidClient(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="akasha"`)
	writeTokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
}

// writeTokenError RFC 6749 §5.2 错误响应。desc 只用 ASCII 可打印字符 (不含 " 与 \)。
func writeTokenError(w http.ResponseWriter, status int, code, desc string) {
	setNoStore(w)
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}
