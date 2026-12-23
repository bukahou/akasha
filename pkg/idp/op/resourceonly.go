package op

import (
	"context"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/pkg/idp/internal/crossorigin"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// # 只给一个资源签 (HandlerDeps.OnlyResource 非 nil)
//
// 应用给自己的接口签访问令牌, 不给别的应用登录。与完整的一套协议端点相比:
//   - 只挂四个端点: 授权、令牌、撤销、RFC 8414 的授权服务器说明; 没有 OIDC 的那几个 (id_token、/userinfo、/jwks、登出)
//   - 授权请求必须带 resource, 逐字等于那一个资源, 否则 invalid_target; OIDC 的参数 (id_token_hint) 不认得, 忽略
//   - 停车的请求交给 HandlerDeps.Park (存到服务端, 换来一个地址)
//   - 公开客户端带了任何客户端认证 (Basic、client_secret、client_assertion) 一律拒绝
//     (draft-ietf-oauth-client-id-metadata-document §5)
//   - 说明、令牌、撤销三处自己对网页放行跨源 (见 openToWebPages); 完整的一套由装配处的全局中间件按端点的种类放行

var resourceOnlyRoutes = []route{
	{Endpoint{asMetadataPath, KindPublic}, methodGet, (*Handler).resourceOnlyMetadata},
	{Endpoint{authorizePath, KindBrowser}, methodGetPost, (*Handler).authorize},
	{Endpoint{tokenPath, KindClientAuth}, methodPost, (*Handler).token},
	{Endpoint{revokePath, KindClientAuth}, methodPost, (*Handler).revoke},
}

// routes 这个 Handler 挂的端点。
func (h *Handler) routes() []route {
	if h.onlyResource != nil {
		return resourceOnlyRoutes
	}
	return routes
}

// openToWebPages 让网页里的客户端调得到这个端点, 并挂上浏览器先问的那一次 (OPTIONS)。这几处都不靠 cookie 认证:
// 说明是公开的, 令牌与撤销靠请求里的授权码、令牌与 PKCE。授权端点是浏览器整页跳转, 不需要, 也不放行。
func (h *Handler) openToWebPages(mux *http.ServeMux, path string, methods []string, serve http.HandlerFunc) http.HandlerFunc {
	mux.HandleFunc(http.MethodOptions+" "+path, func(w http.ResponseWriter, _ *http.Request) {
		crossorigin.ServePreflight(w, crossorigin.AnyOrigin, methods...)
	})
	return func(w http.ResponseWriter, r *http.Request) {
		crossorigin.Allow(w.Header(), crossorigin.AnyOrigin)
		serve(w, r)
	}
}

// checkOnlyResource 授权请求要的是不是那一个资源。只在 OnlyResource 时有要求。
func (h *Handler) checkOnlyResource(q url.Values) error {
	if h.onlyResource == nil || len(q["resource"]) > 1 { // 要了不止一个的, 由 ParseAuthorizeRequest 拒绝
		return nil
	}
	switch q.Get("resource") {
	case h.onlyResource.URI:
		return nil
	case "":
		return authErr(ErrCodeInvalidTarget, "missing required parameter: resource")
	}
	return authErr(ErrCodeInvalidTarget, "the requested resource is not offered here")
}

// resourceOnlyMetadata 授权服务器的说明 (RFC 8414): 只写这里真有的东西。
func (h *Handler) resourceOnlyMetadata(w http.ResponseWriter, r *http.Request) {
	scopes := make([]string, 0, len(h.onlyResource.Scopes))
	for _, s := range h.onlyResource.Scopes {
		scopes = append(scopes, s.Name)
	}
	doc := map[string]any{
		"issuer":                                         h.issuer,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          h.authMethods,
		"revocation_endpoint_auth_methods_supported":     h.authMethods,
		"authorization_response_iss_parameter_supported": true,
	}
	if len(scopes) > 0 {
		doc["scopes_supported"] = scopes
	}
	if h.clientMetadataDocuments {
		doc["client_id_metadata_document_supported"] = true
	}
	for field, path := range map[string]string{"authorization_endpoint": authorizePath, "token_endpoint": tokenPath, "revocation_endpoint": revokePath} {
		endpoint, err := url.JoinPath(h.issuer, mountedPath(h.mount, path))
		if err != nil {
			h.log().ErrorContext(r.Context(), "授权服务器说明的端点地址拼不出来", "err", err, "field", field)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		doc[field] = endpoint
	}
	writeJSON(w, http.StatusOK, doc)
}

// park 停车: 把浏览器送去哪里。
func (h *Handler) parkedLocation(ctx context.Context, next string) (string, error) {
	if h.park == nil {
		return h.login.Resume(next), nil
	}
	return h.park(ctx, next)
}

// authMethodsOf 说明里写哪几种客户端认证方式: 没有固定名单时只有公开客户端。
func authMethodsOf(onlyResource *resource.Resource, listed bool) []string {
	if onlyResource != nil && !listed {
		return []string{"none"}
	}
	return tokenEndpointAuthMethods
}
