package mcpaccess

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/internal/crossorigin"
)

// # MCP 地址的说明文件 (RFC 9728)
//
// 程序调 MCP 地址被拒 (401) 时, 从质询里拿到它的地址, 读出「令牌找谁要」。有的程序不看质询, 直接按规定的位置来取,
// 所以挂两处: 带上 MCP 路径的那一处, 与根下的那一处。

const resourceMetadataPath = "/.well-known/oauth-protected-resource"

// resourceMetadata 只写真有的。
type resourceMetadata struct {
	Resource             string   `json:"resource"`
	Name                 string   `json:"resource_name"`
	AuthorizationServers []string `json:"authorization_servers"`
	BearerMethods        []string `json:"bearer_methods_supported"`
	// Scopes 是 InitialScopes 而不是全部: 程序手里没有质询时, 会照着它一次要全 (MCP 规范: 这里写基本用得上的那几种)。
	// 全部有哪几种, 在授权服务器的说明里
	Scopes []string `json:"scopes_supported,omitempty"`
}

// metadataPathOf 说明文件在 MCP 地址所在主机上的路径 (已编码): 固定的那一段插在主机与路径之间 (§3.1; 只有一个 / 的路径不算路径)。
func metadataPathOf(server *url.URL) string {
	path := server.EscapedPath()
	if path == "/" {
		path = ""
	}
	return resourceMetadataPath + path
}

// Register 挂上全部: 签发方的 (RegisterIssuer) 与 MCP 地址的说明文件 (RegisterResourceMetadata)。
// 两者不在同一个主机名、由两个服务分别接的, 改用那两个分开挂。
func (m *MCPAccess) Register(mux *http.ServeMux) {
	m.RegisterIssuer(mux)
	m.RegisterResourceMetadata(mux)
}

// RegisterIssuer 挂上签发方的: <Mount>/authorize、<Mount>/token、<Mount>/revoke 与 /.well-known/oauth-authorization-server。
// 除了授权端点, 其余三处任何网页都可以调 (都不靠 cookie 认证), 应用不用在外面加跨源的响应头; 要挂在整站的跨站防护外面 (见包说明)。
func (m *MCPAccess) RegisterIssuer(mux *http.ServeMux) { m.handler.Register(mux) }

// RegisterResourceMetadata 挂上 MCP 地址的说明文件: /.well-known/oauth-protected-resource<MCP 地址的路径> 与根下的那一处。
// 任何网页都可以读它 (里面都是公开的)。
func (m *MCPAccess) RegisterResourceMetadata(mux *http.ServeMux) {
	paths := []string{resourceMetadataPath, m.metadataPath}
	for _, path := range slices.Compact(paths) {
		if strings.HasSuffix(path, "/") {
			path += "{$}" // 只要这一个地址, 不要它下面的全部
		}
		mux.HandleFunc("GET "+path, m.serveResourceMetadata)
		mux.HandleFunc("OPTIONS "+path, serveMetadataPreflight)
	}
}

func (m *MCPAccess) serveResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	crossorigin.Allow(w.Header(), crossorigin.AnyOrigin)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resourceMetadata{
		Resource: m.server.URI, Name: m.server.Name, AuthorizationServers: []string{m.issuer}, BearerMethods: []string{"header"}, Scopes: m.server.DefaultScopes,
	})
}

// serveMetadataPreflight 网页里的程序会带自定义的头 (MCP-Protocol-Version) 来取, 浏览器先问一次。
func serveMetadataPreflight(w http.ResponseWriter, _ *http.Request) {
	crossorigin.ServePreflight(w, crossorigin.AnyOrigin, http.MethodGet)
}

// ---- 网页来源 ----

// originOfCaller 带了 Origin 的 (网页里发出的) 只认 MCP 地址自己的来源与 AllowedOrigins 里的, origin 是那一个; 没带的照常, origin 为空。
func (m *MCPAccess) originOfCaller(r *http.Request) (origin string, allowed bool) {
	for _, origin = range r.Header.Values("Origin") {
		if !slices.Contains(m.origins, origin) {
			return "", false
		}
	}
	return origin, true
}

// originOf 一个地址的来源, 写成浏览器会发来的样子: 小写, 默认端口不写。
func originOf(u *url.URL) string {
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	for defaultScheme, port := range map[string]string{"https": ":443", "http": ":80"} {
		if scheme == defaultScheme {
			host = strings.TrimSuffix(host, port)
		}
	}
	return scheme + "://" + host
}

// validOrigin AllowedOrigins 的一项是不是浏览器会发来的写法: 不是的话它永远对不上, 等于没配。
func validOrigin(origin string) bool {
	if federation.CheckOrigin(origin) != nil {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.User == nil && originOf(u) == origin
}
