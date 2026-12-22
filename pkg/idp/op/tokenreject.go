package op

import (
	"context"
	"errors"
	"net/http"
)

// /token 的拒绝: 对外怎么说, 日志里记什么。

// tokenRejection 拒绝一次 /token 请求: code 与 desc 是响应体 (RFC 6749 §5.2), reason 只进日志。
type tokenRejection struct {
	code string
	desc string
	// reason 内部原因, 固定的词, 便于检索; 空 = 判定的地方已经留过痕 (带着更多字段), 端点不再记一行
	reason string
	// parameter 哪个参数 (只会是本服务认得的参数名); 空 = 与参数无关
	parameter string
}

// 同一种凭证的几种拒绝, 对外是同一句。
const (
	descCodeInvalid    = "authorization code is invalid, expired, or already used"
	descRefreshInvalid = "refresh token is invalid, expired, or already used"
)

// grantErrors 兑换与刷新中"请求方的错" → RFC 6749 §5.2 的错误码与说明, 与日志里的原因。
// 表外的错误一律当服务端故障 (500)。逐条比对, 先列具体的 (它们也算后面那条笼统的)。
//
// 重放与无效用同一句说明: 对外不透露"我们识别出了重放" —— 那等于给攻击者反馈,
// 帮他判断哪张票是真的 (重放已在存储层触发连坐撤销并记了安全事件日志)。
// 授权码不属于这个 client 时也用这一句, 不向别的 client 确认这张码存在。分得开的只有日志。
var grantErrors = []struct {
	err error
	tokenRejection
}{
	{ErrPKCEMalformed, tokenRejection{code: "invalid_request", desc: "code_verifier must be 43 to 128 characters of ALPHA / DIGIT / - . _ ~", reason: "code_verifier_malformed"}},
	{errCodeUnknown, tokenRejection{code: "invalid_grant", desc: descCodeInvalid, reason: "code_unknown"}},
	{errCodeExpired, tokenRejection{code: "invalid_grant", desc: descCodeInvalid, reason: "code_expired"}},
	{errCodeOfAnotherClient, tokenRejection{code: "invalid_grant", desc: descCodeInvalid, reason: "code_of_another_client"}},
	{ErrCodeInvalid, tokenRejection{code: "invalid_grant", desc: descCodeInvalid, reason: "code_invalid"}},
	{ErrCodeReplayed, tokenRejection{code: "invalid_grant", desc: descCodeInvalid}},
	{ErrRedirectURIMismatch, tokenRejection{code: "invalid_grant", desc: "redirect_uri does not match the authorization request", reason: "redirect_uri_mismatch"}},
	{ErrPKCEMismatch, tokenRejection{code: "invalid_grant", desc: "code_verifier does not match the code_challenge", reason: "pkce_mismatch"}},
	{errRefreshUnknown, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid, reason: "refresh_unknown"}},
	{errRefreshExpired, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid, reason: "refresh_expired"}},
	{errRefreshOfAnotherClient, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid, reason: "refresh_of_another_client"}},
	{ErrRefreshInvalid, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid, reason: "refresh_invalid"}},
	{ErrRefreshReplayed, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid}},
	{errCodeConsentWithdrawn, tokenRejection{code: "invalid_grant", desc: descCodeInvalid}},
	{ErrConsentWithdrawn, tokenRejection{code: "invalid_grant", desc: descRefreshInvalid}},
	{ErrScopeExceeded, tokenRejection{code: ErrCodeInvalidScope, desc: "none of the requested scopes were originally granted", reason: "scope_not_granted"}},
	{errRequestedScopeUnregistered, tokenRejection{code: ErrCodeInvalidScope, desc: "none of the requested scopes are available any more", reason: "scope_not_registered"}},
	{ErrScopeUnregistered, tokenRejection{code: "invalid_grant", desc: "the granted scopes are not available any more; authorize again", reason: "scope_not_registered"}},
	{ErrUserUnavailable, tokenRejection{code: "invalid_grant", desc: "the user account is not available", reason: "user_unavailable"}},
	{ErrRefreshExpired, tokenRejection{code: "invalid_grant", desc: "refresh token has reached its maximum lifetime; sign in again", reason: "refresh_chain_ended"}},
	{ErrResourceMismatch, tokenRejection{code: ErrCodeInvalidTarget, desc: "resource does not match the authorization grant", reason: "resource_mismatch"}},
}

// grantErrorResponse 把兑换与刷新返回的错误映射成协议错误; ok=false 表示服务端故障。
func grantErrorResponse(err error) (rejection tokenRejection, ok bool) {
	var missing *MissingParameterError
	if errors.As(err, &missing) {
		return missingParameter(missing.Name), true
	}
	for _, e := range grantErrors {
		if errors.Is(err, e.err) {
			return e.tokenRejection, true
		}
	}
	return tokenRejection{}, false
}

func missingParameter(name string) tokenRejection {
	return tokenRejection{code: ErrCodeInvalidRequest, desc: "missing required parameter: " + name, reason: "parameter_missing", parameter: name}
}

// rejectToken 留痕并回 400。
func (h *Handler) rejectToken(w http.ResponseWriter, r *http.Request, clientID string, rejection tokenRejection) {
	h.logTokenRejected(r.Context(), clientID, rejection)
	writeTokenError(w, http.StatusBadRequest, rejection.code, rejection.desc)
}

// logTokenRejected 每次拒绝一行: 哪个客户端、对外的错误码、内部原因。
//
// clientID 只能是认得的客户端的 (见 knownClientID), 认不得时为空: 没登记的 client_id 是对方随便填的。
// 不带凭证 (授权码、refresh、verifier、secret), 不带请求里的其他内容, 也不带是哪个用户。
func (h *Handler) logTokenRejected(ctx context.Context, clientID string, rejection tokenRejection) {
	if rejection.reason == "" {
		return
	}
	attrs := []any{"event", eventTokenRejected, "client_id", clientID, "error", rejection.code, "reason", rejection.reason}
	if rejection.parameter != "" {
		attrs = append(attrs, "parameter", rejection.parameter)
	}
	h.log().InfoContext(ctx, "拒绝了换令牌的请求", attrs...)
}

// knownClientID 请求自称的 clientID, 认得才交回来, 认不得为空串 (日志用; 这时还没核对 secret)。
func (h *Handler) knownClientID(ctx context.Context, claimed string) string {
	c, err := h.backChannel.FindByClientID(ctx, claimed)
	if err != nil {
		return ""
	}
	return c.ClientID
}
