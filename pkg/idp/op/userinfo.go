package op

import (
	"errors"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// # UserInfo 端点 (OIDC Core §5.3)
//
// RP 拿 access_token 来问"这个 token 对应的用户是谁"。
//
// # 本项目其实不需要它
//
// akasha 的 id_token 已含全部 claims, 第一方应用拿到就够了。实现它纯粹为了
// 互操作性: 通用 RP 库 (尤其配置为"从 userinfo 补全用户信息"时) 会来调,
// 缺这个端点就会出现"接 Keycloak 正常、接 akasha 报错"。
//
// # pairwise 带来的反查难题
//
// sub = HMAC(salt, client_id \0 internal_id) 是单向的, 拿到 (client_id, sub) 推不回用户。
// 而 access_token 里【绝不能】放内部标识 —— 放了下游一比对就破功。
// 解法是服务端记一张 (client_id, sub) → user_id 的映射表 (见 pairwise_subs)。

// userinfo GET/POST /userinfo, Bearer 认证。错误按 RFC 6750 §3 回 WWW-Authenticate。
func (h *Handler) userinfo(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		// RFC 6750 §3.1: 请求里没有任何认证信息时只回 realm, 不带错误码
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+h.realm+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// access_token 是本服务签的 RS256 JWT, 直接验签即可 —— 无需查库。
	// 签名、算法、exp 由验证方固定校验; iss 与 aud 必须都是本服务 (RFC 9068 §4):
	// aud 是本服务, 说明这张票是签给 /userinfo 用的, 而不是签给某个 client 的 id_token
	// 或签给别的资源服务器的票。
	tok, err := h.verifier.VerifyToken(r.Context(), token, jwt.WithIssuer(h.issuer), jwt.WithAudience(h.issuer))
	if errors.Is(err, ErrVerificationUnavailable) {
		// 说不清这张令牌对不对: 回「令牌无效」会让客户端把好好的令牌扔掉
		h.log().ErrorContext(r.Context(), "userinfo 暂时验不了 access_token", "err", err)
		setNoStore(w)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": ErrCodeTemporarilyUnavailable})
		return
	}
	if err != nil {
		h.log().InfoContext(r.Context(), "userinfo 的 access_token 验证失败", "err", err)
		h.writeInvalidToken(w)
		return
	}

	clientID, sub, reason := accessTokenSubject(tok)
	if reason != "" {
		h.log().InfoContext(r.Context(), "userinfo 拒绝 access_token", "reason", reason)
		h.writeInvalidToken(w)
		return
	}

	userID, err := h.svc.LookupUserBySub(r.Context(), clientID, sub)
	if err != nil {
		h.log().ErrorContext(r.Context(), "userinfo 反查失败", "err", err, "client_id", clientID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if userID == "" {
		// token 签名有效但映射不存在: 用户已被删, 或映射登记时出过错
		h.writeInvalidToken(w)
		return
	}

	u, err := h.svc.UserClaims(r.Context(), userID)
	if err != nil {
		h.log().ErrorContext(r.Context(), "userinfo 取用户失败", "err", err, "client_id", clientID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if !u.Usable() {
		// 封禁用户的 access_token 在过期前仍能验签通过 —— userinfo 这里能拦下。
		// 账号停用后这张票代表的授权已不成立, 等同被撤销: RFC 6750 §3.1 的 invalid_token
		// ("revoked … or invalid for other reasons")。403 insufficient_scope 说的是
		// 范围不够, 不适用。
		h.writeInvalidToken(w)
		return
	}

	// 字段集由 access_token 里的 scope 决定, 与 id_token 走同一份映射 ——
	// 两个出口给出不一致的字段集会让 RP 无所适从 (它无从判断哪个才算数)。
	scope, _ := tok.Claims.(jwt.MapClaims)["scope"].(string)
	resp := identityClaims(u, scope)
	// sub 无条件返回, 且必须与 access_token 中的一致
	// (OIDC Core §5.3.2 要求 RP 校验这点; 不一致时 RP 应当拒绝这次响应)
	resp["sub"] = sub

	// 用户资料同样不该被中间层缓存 (OIDC Core §5.3.2 建议)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// writeInvalidToken RFC 6750 §3.1 的 invalid_token: 401, 并在 WWW-Authenticate 里说明原因。
func (h *Handler) writeInvalidToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="`+h.realm+`", error="invalid_token"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}

// bearerToken 从 Authorization 头取 Bearer 凭证。
//
// 只认请求头。规范也允许表单字段与 query 参数, 但后两者会把 token 留在
// 访问日志与 Referer 里 —— 不提供比提供更安全, 且主流 RP 都用请求头。
func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		return strings.TrimSpace(auth[len(prefix):])
	}
	return ""
}

// accessTokenSubject 从【已验证】的 access_token 中取出反查所需的 (client_id, sub)。
// reason 非空表示拒绝, 内容仅供日志。
//
// # 为什么查 typ
//
// RFC 9068 §4: 资源服务器必须核对 typ 是 at+jwt, 拒绝其他种类的令牌。本服务签的
// id_token 也是同一把密钥签的 JWT; 它的 aud 是 client 而不是本服务, 在验签那一步
// 已经被拒, typ 是独立的第二道: 将来哪种令牌的 aud 与 access_token 撞上, 也不会被
// 当成 access_token。
//
// # 为什么反查用 client_id 而不是 aud
//
// aud 回答"这张票能拿去哪用" (= 本服务), client_id 回答"这张票发给了谁"。
// pairwise 映射的键是 client, 所以用 client_id (RFC 9068 §2.2)。
func accessTokenSubject(tok *jwt.Token) (clientID, sub, reason string) {
	typ, _ := tok.Header["typ"].(string)
	if !isAccessTokenType(typ) {
		return "", "", "typ 不是 at+jwt: " + typ
	}
	claims, _ := tok.Claims.(jwt.MapClaims)
	sub, _ = claims["sub"].(string)
	clientID, _ = claims["client_id"].(string)
	if sub == "" {
		return "", "", "缺少 sub"
	}
	if clientID == "" {
		return "", "", "缺少 client_id"
	}
	return clientID, sub, ""
}

// isAccessTokenType typ 是否标明 JWT access_token。媒体类型不区分大小写,
// 且可以省略 "application/" 前缀 (RFC 7515 §4.1.9)。
func isAccessTokenType(typ string) bool {
	return strings.EqualFold(typ, typAccessToken) || strings.EqualFold(typ, "application/"+typAccessToken)
}
