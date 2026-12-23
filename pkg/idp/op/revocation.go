package op

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// # 撤销接口 (RFC 7009)
//
// 客户端主动作废自己手里的令牌, 例如用户在客户端那边断开连接。认 refresh 与随机串的访问令牌 (见 accesstoken.go)。
// JWT 的访问令牌是自包含的, 资源服务器离线验签, 签出去就收不回, 到期为止。
// 交来的是签给它自己、还有效的访问令牌时, 照实回 unsupported_token_type (§2.2.1): 回 200 的话, 它会以为已经撤销了。
// 查不到的串按 §2.2 照样回 200 —— 规范规定无效的令牌不算错误。
//
// 作废的是这张 refresh 所在的整个家族 (同一次授权滚动出来的全部 refresh):
// §2.1 写明撤销 refresh 时应当一并作废同一授权的其他令牌。
//
// 同意记录不动: 撤销令牌是「这个客户端不再用这次授权」, 不是「用户收回同意」;
// 收回同意在「已授权的应用」页。

// revocationParams /revoke 读取的参数, 每个最多出现一次。
var revocationParams = []string{"token", "token_type_hint", "client_id", "client_secret"}

var errNotTokenOwner = errors.New("令牌不属于这个 client")

// errCodeUnsupportedTokenType RFC 7009 §2.2.1: 不支持撤销这种令牌。
const errCodeUnsupportedTokenType = "unsupported_token_type"

// isOwnAccessToken token 是不是本服务签给 clientID、还没过期的访问令牌 (登录的或给资源的)。
// 返回错误 = 这会儿验不了, 说不清。
func (h *Handler) isOwnAccessToken(ctx context.Context, token, clientID string) (bool, error) {
	if h.svc.registered != nil {
		return false, nil // 访问令牌是随机串, 已经按登记查过了
	}
	tok, err := h.verifier.VerifyToken(ctx, token, jwt.WithIssuer(h.issuer))
	if errors.Is(err, ErrVerificationUnavailable) {
		return false, err
	}
	if err != nil {
		return false, nil
	}
	holder, _, reason := accessTokenSubject(tok)
	return reason == "" && holder == clientID, nil
}

// revoke POST /revoke。
func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "request body is not a valid form")
		return
	}
	if name, repeated := repeatedParam(r.PostForm, revocationParams); repeated {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "parameter "+name+" must not be repeated")
		return
	}
	// 客户端认证与 /token 相同 (§2.1: 按这个客户端登记的认证方式)
	clientID, clientSecret, err := clientCredentials(r)
	if err != nil {
		var re *InvalidRequestError
		if errors.As(err, &re) {
			writeTokenError(w, http.StatusBadRequest, "invalid_request", re.Desc)
			return
		}
		h.writeInvalidClient(w)
		return
	}
	c, _, ok := h.authenticateClient(w, r, clientID, clientSecret)
	if !ok {
		return
	}
	token := r.PostForm.Get("token")
	if token == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "missing required parameter: token")
		return
	}

	owned := func(rt *RefreshToken) error {
		if rt.ClientID != c.ClientID {
			return errNotTokenOwner
		}
		return nil
	}
	rt, expired, err := h.svc.grants.RevokeRefreshFamily(r.Context(), token, owned, time.Now())
	if errors.Is(err, ErrRefreshInvalid) {
		// 不是 refresh: 随机串的访问令牌登记着, 真的能撤销
		rt, expired, err = h.svc.revokeByAccessToken(r.Context(), token, owned, time.Now())
	}
	switch {
	case errors.Is(err, ErrRefreshInvalid):
		own, verr := h.isOwnAccessToken(r.Context(), token, c.ClientID)
		if verr != nil {
			h.log().ErrorContext(r.Context(), "撤销时暂时验不了交来的令牌", "err", verr, "client_id", c.ClientID)
			writeTokenError(w, http.StatusServiceUnavailable, "server_error", "the token could not be revoked; try again")
			return
		}
		if own {
			writeTokenError(w, http.StatusBadRequest, errCodeUnsupportedTokenType, "access tokens cannot be revoked; they stay valid until they expire")
			return
		}
		// 查不到: 已清理的 refresh、过期的访问令牌、别的客户端的访问令牌或随便一个串 —— 规范要求照样回 200 (§2.2),
		// 也不告诉它那是什么
		setNoStore(w)
		w.WriteHeader(http.StatusOK)
		return
	case errors.Is(err, errNotTokenOwner):
		// §2.1: 令牌不是发给这个客户端的, 拒绝并告诉它
		h.log().WarnContext(r.Context(), "撤销请求的令牌不属于这个 client", "event", eventTokenRevoked, "client_id", c.ClientID, "result", "not_owner")
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", "the token was not issued to this client")
		return
	case err != nil:
		h.log().ErrorContext(r.Context(), "撤销令牌失败", "err", err, "client_id", c.ClientID)
		writeTokenError(w, http.StatusServiceUnavailable, "server_error", "the token could not be revoked; try again")
		return
	}
	h.log().InfoContext(r.Context(), "客户端撤销令牌", "event", eventTokenRevoked, "client_id", c.ClientID,
		"resource", rt.Resource, "refresh_expired", expired)
	setNoStore(w)
	w.WriteHeader(http.StatusOK)
}
