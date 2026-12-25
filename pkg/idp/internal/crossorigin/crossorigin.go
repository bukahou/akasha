// Package crossorigin 让网页里的程序跨源调用【不靠 cookie 认证】的端点 (CORS): 没有这几个响应头, 浏览器会在脚本拿到响应之前拦下,
// 服务端的日志里看不出异常。
//
// 能不能放行, 看端点靠什么认证: 靠请求参数或 Authorization 头的、本来就公开的, 可以放行 —— 浏览器不会自动附带这些; 靠 cookie 的
// 绝不放行, 那等于让任何网站借用用户的 cookie。这里从不回 Access-Control-Allow-Credentials, 跨源的请求不会带上 cookie。
package crossorigin

import (
	"net/http"
	"strings"
)

// AnyOrigin 对任何网页放行。
const AnyOrigin = "*"

// exposed 不列出来, 网页里的脚本就读不到: 认证为什么失败、多久之后再来、MCP 的会话与协议版本。
const exposed = "WWW-Authenticate, Retry-After, Mcp-Session-Id, MCP-Protocol-Version"

// Allow 对 origin 放行 (AnyOrigin, 或请求头 Origin 里核对过的那一个)。写响应之前调。
func Allow(h http.Header, origin string) {
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Expose-Headers", exposed)
	if origin != AnyOrigin {
		h.Add("Vary", "Origin")
	}
}

// IsPreflight 是不是浏览器在真正的请求之前先问的那一次。
func IsPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
}

// ServePreflight 答复「先问的那一次」: 准许 methods 与任何请求头。
func ServePreflight(w http.ResponseWriter, origin string, methods ...string) {
	Allow(w.Header(), origin)
	w.Header().Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
	// 规范里 * 不含 Authorization, 要单独写出来
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, *")
	w.Header().Set("Access-Control-Max-Age", "3600")
	w.WriteHeader(http.StatusNoContent)
}
