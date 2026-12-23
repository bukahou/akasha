package op

import (
	"context"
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
// 且与成功响应一样带 Cache-Control: no-store。每次拒绝记一行原因 (见 logTokenRejected)。
func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		h.rejectToken(w, r, "", tokenRejection{code: ErrCodeInvalidRequest, desc: "request body is not a valid form", reason: "form_malformed"})
		return
	}
	if name, repeated := repeatedParam(r.PostForm, tokenParams); repeated {
		h.rejectToken(w, r, h.knownClientID(ctx, claimedClientID(r)), tokenRejection{code: ErrCodeInvalidRequest,
			desc: "parameter " + name + " must not be repeated", reason: "parameter_repeated", parameter: name})
		return
	}

	clientID, clientSecret, err := clientCredentials(r)
	if err != nil {
		known := h.knownClientID(ctx, claimedClientID(r))
		var re *InvalidRequestError
		if errors.As(err, &re) {
			h.rejectToken(w, r, known, tokenRejection{code: ErrCodeInvalidRequest, desc: re.Desc, reason: re.reason})
			return
		}
		h.logTokenRejected(ctx, known, tokenRejection{code: errCodeInvalidClient, reason: "client_credentials_malformed"})
		h.writeInvalidClient(w)
		return
	}
	c, failed, ok := h.authenticateClient(w, r, clientID, clientSecret)
	if !ok {
		h.logTokenRejected(ctx, failed.clientID, tokenRejection{code: errCodeInvalidClient, reason: failed.reason})
		return
	}
	res, rejection := h.tokenResource(r.PostForm)
	if rejection != nil {
		h.rejectToken(w, r, c.ClientID, *rejection)
		return
	}
	if res == nil && r.PostForm.Get("grant_type") == "refresh_token" {
		res = h.resourceOfRefresh(ctx, r.PostForm.Get("refresh_token"))
	}

	var ts *TokenSet
	switch grantType := r.PostFormValue("grant_type"); grantType {
	case "authorization_code":
		ts, err = h.svc.ExchangeCode(ctx,
			c.ClientID,
			r.PostFormValue("code"),
			r.PostFormValue("code_verifier"),
			r.PostFormValue("redirect_uri"),
			res,
			h.grantConsent(c, res),
		)
	case "refresh_token":
		ts, err = h.svc.RefreshTokens(ctx, c.ClientID, r.PostFormValue("refresh_token"), r.PostFormValue("scope"), res, h.grantConsent(c, res))
	case "":
		h.rejectToken(w, r, c.ClientID, missingParameter("grant_type"))
		return
	default:
		h.rejectToken(w, r, c.ClientID, tokenRejection{code: "unsupported_grant_type",
			desc: "grant_type must be authorization_code or refresh_token", reason: "grant_type_unsupported"})
		return
	}

	if err != nil {
		if rejection, ok := grantErrorResponse(err); ok {
			h.rejectToken(w, r, c.ClientID, rejection)
			return
		}
		// 只有真正的服务端故障才配 500 —— 分错了会让 RP 把"用户被封禁"当成
		// akasha 宕机去重试, 而不是引导用户重新登录。
		h.log().ErrorContext(ctx, "token 签发失败", "err", err, "client_id", c.ClientID)
		writeTokenError(w, http.StatusInternalServerError, "server_error", "internal server error")
		return
	}
	h.log().InfoContext(ctx, "签发 token", "client_id", c.ClientID)
	audit.Notify(ctx, h.logger, h.events, audit.Event{Kind: audit.TokenIssued, UserID: ts.issued.userID,
		ClientID: ts.issued.clientID, Resource: ts.issued.resource, Scope: ts.issued.scope, Grant: r.PostFormValue("grant_type")})
	// RFC 6749 §5.1 REQUIRED: token 响应装着凭证, 绝不能被任何中间层缓存。
	// (对比 /jwks 那边发的是 public max-age —— 公钥本就该被缓存, 两者刚好相反)
	setNoStore(w)
	writeJSON(w, http.StatusOK, ts)
}

// tokenResource /token 请求里的 resource (RFC 8707 §2.2): 没带返回 nil。
// rejection 非 nil 表示要回 invalid_target。
//
// 带了的必须登记过。与授权时是否一致由 Service 在消费凭证之前核对 ——
// 授权时带了资源、兑换时没带, 同样不一致。只给一个资源签时 (OnlyResource) 没带就是那一个 (RFC 8707 §2.2 允许有默认的)。
// 续期时没带的见 resourceOfRefresh。
func (h *Handler) tokenResource(form url.Values) (res *resource.Resource, rejection *tokenRejection) {
	if len(form["resource"]) > 1 {
		return nil, &tokenRejection{code: ErrCodeInvalidTarget, desc: "only one resource may be requested", reason: "resource_repeated"}
	}
	uri := form.Get("resource")
	if uri == "" {
		return h.onlyResource, nil // 平时是 nil
	}
	res, err := h.resources.FindResource(uri)
	if err != nil {
		return nil, &tokenRejection{code: ErrCodeInvalidTarget, desc: "the requested resource is not registered", reason: "resource_not_registered"}
	}
	return res, nil
}

// resourceOfRefresh 续期没带 resource 时, 就是授权时的那一个: 令牌本来只能给它用, 说不说都一样, 而有的客户端续期时不说
// (golang.org/x/oauth2; 官方的 Go MCP 开发包用它)。登录的、查不到的、资源已不在登记里的返回 nil, 照没带处理, 由 Service 核对。
func (h *Handler) resourceOfRefresh(ctx context.Context, refreshToken string) *resource.Resource {
	rt, err := h.svc.records.FindRefresh(ctx, HashOpaque(refreshToken))
	if err != nil || rt == nil || rt.Resource == "" {
		return nil // 查询出错的, Service 接着查同一张时会报出来
	}
	res, err := h.resources.FindResource(rt.Resource)
	if err != nil {
		return nil
	}
	return res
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
		return "", "", &InvalidRequestError{Desc: "client authentication must use only one method", reason: "client_auth_ambiguous"}
	}
	clientID, idErr := url.QueryUnescape(user)
	clientSecret, secretErr := url.QueryUnescape(pass)
	if idErr != nil || secretErr != nil {
		return "", "", errors.New("Basic 认证的凭证不是合法的表单编码")
	}
	if formID != "" && formID != clientID {
		return "", "", &InvalidRequestError{Desc: "client_id in the body does not match the authenticated client", reason: "client_id_mismatch"}
	}
	return clientID, clientSecret, nil
}

// claimedClientID 请求自称是哪个客户端 (还没认证, 也不管写得合不合规): 有 Basic 用它的用户名, 否则用表单里的。
func claimedClientID(r *http.Request) string {
	user, _, basic := r.BasicAuth()
	if !basic {
		return r.PostForm.Get("client_id")
	}
	if id, err := url.QueryUnescape(user); err == nil {
		return id
	}
	return ""
}

// clientAuthFailure 客户端认证没过的原因 (日志用)。
type clientAuthFailure struct {
	clientID string // 登记过的才有
	reason   string // 空 = 别处已经留过痕
}

// authenticateClient 后信道 client 认证 (/token、/revoke): 找到登记 → 按 client_id 限流 →
// 核对 secret。写出了响应 (认证失败或超限) 时 ok 为 false, failed 是没过的原因 (超限的由限流那一层留痕, 原因为空)。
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
// 没有可被放大的 secret 核对, 查库的量由按来源地址的限流管。它们带了任何客户端认证都拒绝 (见 unexpectedClientAuth)。
func (h *Handler) authenticateClient(w http.ResponseWriter, r *http.Request, clientID, clientSecret string) (c *client.Client, failed clientAuthFailure, ok bool) {
	c, err := h.backChannel.FindByClientID(r.Context(), clientID)
	if err != nil {
		h.writeInvalidClient(w)
		return nil, clientAuthFailure{reason: "client_unknown"}, false
	}
	if h.clientLimiter != nil && !c.FromMetadataDocument {
		if quota := h.clientLimiter.Take(r.Context(), c.ClientID); !quota.Allowed {
			WriteRateLimited(w, quota.RetryAfter)
			return nil, clientAuthFailure{clientID: c.ClientID}, false
		}
	}
	if err := c.VerifySecret(clientSecret); err != nil {
		h.writeInvalidClient(w)
		return nil, clientAuthFailure{clientID: c.ClientID, reason: "client_secret_mismatch"}, false
	}
	if h.unexpectedClientAuth(r, c) {
		h.writeInvalidClient(w)
		return nil, clientAuthFailure{clientID: c.ClientID, reason: "client_auth_unexpected"}, false
	}
	return c, clientAuthFailure{}, true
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
func (h *Handler) writeInvalidClient(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+h.realm+`"`)
	writeTokenError(w, http.StatusUnauthorized, errCodeInvalidClient, "client authentication failed")
}

// unexpectedClientAuth 公开客户端带了客户端认证: 它没有凭证可带, 带了就是没按说明来
// (draft-ietf-oauth-client-id-metadata-document §5)。只对按网址认的, 以及只给一个资源签时 (OnlyResource) 的全部公开客户端
// 这样严; 固定名单里的只有带了 client_secret 才拒绝 (Client.VerifySecret), Basic 的空密码与 client_assertion 不理。
func (h *Handler) unexpectedClientAuth(r *http.Request, c *client.Client) bool {
	if !c.IsPublic() || h.onlyResource == nil && !c.FromMetadataDocument {
		return false
	}
	_, _, basic := r.BasicAuth()
	return basic || r.PostForm.Get("client_assertion") != "" || r.PostForm.Get("client_assertion_type") != ""
}

// errCodeInvalidClient RFC 6749 §5.2: 客户端认证失败。
const errCodeInvalidClient = "invalid_client"

// writeTokenError RFC 6749 §5.2 错误响应。desc 只用 ASCII 可打印字符 (不含 " 与 \)。
func writeTokenError(w http.ResponseWriter, status int, code, desc string) {
	setNoStore(w)
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}
