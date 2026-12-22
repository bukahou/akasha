package op

import (
	"context"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// id_token_hint: 应用把以前拿到的 id_token 交回来, 说明「这是谁、签给哪个客户端的」。/authorize 用它要求登录的是
// 同一个人, /end_session 用它认出客户端与用户。

var (
	errHintNotIDToken = errors.New("不是 id_token")
	errHintNotOurs    = errors.New("不是本服务签发的")
	errHintIncomplete = errors.New("缺少 aud 或 sub")
)

// verifyIDTokenHint 核对一张 id_token_hint, 返回它的 aud (客户端) 与 sub (pairwise)。
//
// 必须验签: 否则谁都能伪造一张, 指定是哪个客户端、哪个人。但不看过期 —— 应用手上那张多半已经过期,
// 它在这里只用来认人, 不承担任何授权作用。签名之外还要是本服务签的 id_token: iss 是自己, 头部 typ 是
// id_token 的 (访问令牌的 aud 是 issuer 或资源地址, 不是客户端)。
//
// 含 ErrVerificationUnavailable 的错误是这边暂时验不了, 别的都是这张不对。
func (h *Handler) verifyIDTokenHint(ctx context.Context, hint string) (aud, sub string, err error) {
	tok, err := h.verifier.VerifyTokenIgnoringExpiry(ctx, hint)
	if err != nil {
		return "", "", fmt.Errorf("验签失败: %w", err)
	}
	if typ, _ := tok.Header["typ"].(string); typ != typIDToken {
		return "", "", fmt.Errorf("%w (typ %q)", errHintNotIDToken, typ)
	}
	claims, _ := tok.Claims.(jwt.MapClaims)
	if iss, _ := claims["iss"].(string); iss != h.issuer {
		return "", "", errHintNotOurs
	}
	aud, _ = claims["aud"].(string)
	sub, _ = claims["sub"].(string)
	if aud == "" || sub == "" {
		return "", "", errHintIncomplete
	}
	return aud, sub, nil
}

// hintedSubject 授权请求带的 id_token_hint 说的是谁 (在这个客户端里的 sub); 没带返回空串。
// 认不出、或不是签给这个客户端的, 回 invalid_request: 不理它照常签, 就是把别人的登录当成应用要的那个人。
func (h *Handler) hintedSubject(ctx context.Context, req *AuthorizeRequest) (string, error) {
	if req.IDTokenHint == "" {
		return "", nil
	}
	aud, sub, err := h.verifyIDTokenHint(ctx, req.IDTokenHint)
	if errors.Is(err, ErrVerificationUnavailable) {
		return "", err
	}
	if err != nil || aud != req.ClientID {
		h.log().InfoContext(ctx, "授权请求的 id_token_hint 认不出, 或不是签给这个客户端的", "err", err, "client_id", req.ClientID)
		return "", authErr(ErrCodeInvalidRequest, "id_token_hint is not an ID token issued to this client")
	}
	return sub, nil
}

// hintedOtherUserDesc 登录回来的不是 id_token_hint 说的那个人时回投的说明 (OIDC Core §3.1.2.2)。
const hintedOtherUserDesc = "the signed-in user is not the one identified by id_token_hint"

// isHintedUser 登录回来的 u 是不是 id_token_hint 说的那个人; 没带 hint 时总是。
func (h *Handler) isHintedUser(a *authorization, u *account.User) bool {
	if a.hintSub == "" {
		return true
	}
	return u != nil && u.InternalID != "" && PairwiseSub(a.req.ClientID, u.InternalID, h.svc.pairwiseSalt) == a.hintSub
}

// checkHintedUser 同 isHintedUser, 按编号读用户; 不是同一个人时返回要回投的 login_required。
func (h *Handler) checkHintedUser(ctx context.Context, a *authorization, userID account.UserID) error {
	if a.hintSub == "" {
		return nil
	}
	u, err := h.svc.users.GetUserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("核对 id_token_hint 时读用户失败: %w", err)
	}
	if !h.isHintedUser(a, u) {
		return authErr(ErrCodeLoginRequired, hintedOtherUserDesc)
	}
	return nil
}
