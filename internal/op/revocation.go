package op

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/bukahou/akasha/internal/client"
)

// # 撤销接口 (RFC 7009)
//
// 客户端主动作废自己手里的令牌, 例如用户在客户端那边断开连接。只认 refresh:
// 访问令牌是自包含的 JWT, 资源服务器离线验签, 签出去就收不回, 到期为止。
// 交来的是访问令牌或查不到的串时, 按 §2.2 照样回 200 —— 规范规定无效的令牌不算错误,
// 客户端也不必知道它交来的是哪一种。
//
// 作废的是这张 refresh 所在的整个家族 (同一次授权滚动出来的全部 refresh):
// §2.1 写明撤销 refresh 时应当一并作废同一授权的其他令牌。
//
// 同意记录不动: 撤销令牌是「这个客户端不再用这次授权」, 不是「用户收回同意」;
// 收回同意在「已授权的应用」页。

// revocationParams /revoke 读取的参数, 每个最多出现一次。
var revocationParams = []string{"token", "token_type_hint", "client_id", "client_secret"}

var errNotTokenOwner = errors.New("令牌不属于这个 client")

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
		writeInvalidClient(w)
		return
	}
	c, err := client.Authenticate(r.Context(), h.clients, clientID, clientSecret)
	if err != nil {
		writeInvalidClient(w)
		return
	}
	token := r.PostForm.Get("token")
	if token == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "missing required parameter: token")
		return
	}

	rt, expired, err := h.svc.grants.RevokeRefreshFamily(r.Context(), token, func(rt *RefreshToken) error {
		if rt.ClientID != c.ClientID {
			return errNotTokenOwner
		}
		return nil
	}, time.Now())
	switch {
	case errors.Is(err, ErrRefreshInvalid):
		// 查不到: 访问令牌、已清理的 refresh 或随便一个串 —— 规范要求照样回 200 (§2.2)
		setNoStore(w)
		w.WriteHeader(http.StatusOK)
		return
	case errors.Is(err, errNotTokenOwner):
		// §2.1: 令牌不是发给这个客户端的, 拒绝并告诉它
		slog.Warn("撤销请求的令牌不属于这个 client", "event", eventTokenRevoked, "client_id", c.ClientID, "result", "not_owner")
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", "the token was not issued to this client")
		return
	case err != nil:
		slog.Error("撤销令牌失败", "err", err, "client_id", c.ClientID)
		writeTokenError(w, http.StatusServiceUnavailable, "server_error", "the token could not be revoked; try again")
		return
	}
	slog.Info("客户端撤销令牌", "event", eventTokenRevoked, "client_id", c.ClientID,
		"resource", rt.Resource, "refresh_expired", expired)
	setNoStore(w)
	w.WriteHeader(http.StatusOK)
}
