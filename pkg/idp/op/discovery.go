package op

import (
	"fmt"
	"net/http"
	"net/url"
)

// discoveryEndpoints 发现文档里的端点地址: 字段名 → 端点路径 (地址 = issuer + 路径)。
var discoveryEndpoints = map[string]string{
	"authorization_endpoint": authorizePath,
	"token_endpoint":         tokenPath,
	"jwks_uri":               jwksPath,
	"userinfo_endpoint":      userinfoPath,
	"end_session_endpoint":   endSessionPath,
	// 撤销接口 (RFC 7009), 客户端认证与 /token 相同
	"revocation_endpoint": revokePath,
}

// discovery RFC 8414 / OIDC Discovery 发现文档。
func (h *Handler) discovery(w http.ResponseWriter, r *http.Request) {
	doc := map[string]any{
		"issuer":                   h.issuer,
		"response_types_supported": []string{"code"},
		"grant_types_supported":    []string{"authorization_code", "refresh_token"},
		// pairwise: 每个 client 拿到不同的 sub, 下游之间无法比对出"这是同一个人"。
		// 各下游面向完全不同的人群, 身份隔离是刻意的。
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		// offline_access: 申请了它才签 refresh (OIDC Core §11)
		"scopes_supported":                           []string{"openid", "email", "profile", "offline_access"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      tokenEndpointAuthMethods,
		"revocation_endpoint_auth_methods_supported": tokenEndpointAuthMethods,
		// 授权响应 (成功与失败) 都带 iss (RFC 9207 §3)
		"authorization_response_iss_parameter_supported": true,
		"response_modes_supported":                       []string{"query"},
		// 不支持请求对象 (OIDC Core §6): 不声明时 request_uri_parameter_supported
		// 的缺省值是 true (OIDC Discovery §3), 通用 RP 会以为可以用
		"request_parameter_supported":     false,
		"request_uri_parameter_supported": false,
		// 声明 none 是有意义的: 它告诉 RP "静默认证这条路存在但会失败",
		// RP 据此知道该拿到 login_required 而不是超时。
		// select_account: 每次都让用户在上游选账号。
		// consent: 需要同意的授权带上它, 同意过也再问一次 (免同意的授权不受它影响)。
		// 不声明 login: 强制重新输入凭据要上游配合, 上游不支持时本服务做不到;
		// 带 login 的请求照常受理, 只是不保证用户重新输入过凭据
		"prompt_values_supported": []string{promptNone, promptSelectAccount, promptConsent},
		// claims_supported 让 RP 知道能拿到哪些字段, 不必靠试。
		// 后半段那些【按 scope 分发】(见 identityClaims): 只申请 openid 的 RP
		// 一个都拿不到 —— 这里声明的是"能拿到什么", 不是"一定会拿到什么"
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "azp", "at_hash", "nonce",
			"email", "email_verified", // scope=email
			"name", "picture", // scope=profile
		},
	}
	for field, path := range discoveryEndpoints {
		endpoint, err := url.JoinPath(h.issuer, mountedPath(h.mount, path))
		if err != nil {
			h.log().ErrorContext(r.Context(), "发现文档的端点地址拼不出来", "err", err, "field", field)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		doc[field] = endpoint
	}
	// 页面支持的界面语言 (ui_locales 认得的值)
	if len(h.uiLocales) > 0 {
		doc["ui_locales_supported"] = h.uiLocales
	}
	// 按网址认客户端 (draft-ietf-oauth-client-id-metadata-document §8): 只在部署者列了
	// 可信前缀时声明。客户端据此决定拿网址当 client_id, 没开时声明了只会让它们来了就失败
	if h.clientMetadataDocuments {
		doc["client_id_metadata_document_supported"] = true
	}
	writeJSON(w, http.StatusOK, doc)
}

// tokenEndpointAuthMethods /token 与 /revoke 认的客户端认证方式。
var tokenEndpointAuthMethods = []string{"client_secret_post", "client_secret_basic", "none"}

// jwksMaxAge 公钥集的缓存时长。
//
// 不发缓存头时 RP 每次验签都可能回源, akasha 就成了验签路径上的实时依赖。
// 1 小时是主流 OP 的量级 (Google 同级)。轮换安全性不受影响: 新旧公钥并存于
// JWKS 中, 旧 token 在自然过期前始终验得过, 缓存过期后新公钥自然被取到。
const jwksMaxAge = 3600

// jwks 在用公钥集。从进程内的快照取 (见 keys.ActiveKeySet), 不查库, 也就没有失败的分支:
// 数据库抖动时下游照样拿得到公钥。
func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", jwksMaxAge))
	writeJSON(w, http.StatusOK, h.keySet.PublishedKeySet())
}
