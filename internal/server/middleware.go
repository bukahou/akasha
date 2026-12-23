package server

import (
	"context"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/securityheaders"
)

// # 为什么 IdP 尤其需要这组头
//
// 登录页是钓鱼与点击劫持的首选目标: 攻击者把真实的 akasha 登录框透明嵌进自己的
// 页面, 用户看到的地址栏是攻击者的域名, 填的却是真实表单; 或用透明 iframe 覆盖
// 诱导点击完成一次非本意的授权。对标产品 (Keycloak / Hydra / Auth0) 无一例外
// 默认发送这些头。
const (
	// hstsPolicy 一年 + 子域。仅在 issuer 为 https 时发送 ——
	// 明文 HTTP 下浏览器会忽略它, 发了只是噪音。
	hstsPolicy = "max-age=31536000; includeSubDomains"
)

// SecurityHeaders 给所有响应加上浏览器侧防护头。
//
// issuerHTTPS 由调用方按 issuer 是否 https 传入, 而非猜测请求协议 —— 在终止
// TLS 的反向代理后面 r.TLS 恒为 nil, 靠它判断会永远不发 HSTS。
// 本包不自己解析 issuer: "是不是 https" 只在配置层判断一次。
func SecurityHeaders(issuerHTTPS bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", securityheaders.ContentSecurityPolicy())
		// X-Frame-Options 是 frame-ancestors 的老浏览器回退, 两者并存是通行做法
		h.Set("X-Frame-Options", "DENY")
		// 禁 MIME 嗅探: 防止把 JSON 响应当成 HTML/JS 执行
		h.Set("X-Content-Type-Options", "nosniff")
		// 不外泄 Referer —— URL 里可能带 state/code 等一次性凭证
		h.Set("Referrer-Policy", "no-referrer")
		if issuerHTTPS {
			h.Set("Strict-Transport-Security", hstsPolicy)
		}
		next.ServeHTTP(w, r)
	})
}

// CORS 给浏览器可直连的端点放行跨源请求。
//
// # 为什么需要
//
// SPA 作为 public client 时, 换 token 这一步发生在【浏览器里】而不是服务端。
// 没有 CORS 头, 浏览器会在 JS 拿到响应前就把它拦掉 —— 这不是 akasha 拒绝了
// 请求, 而是浏览器的同源策略, 服务端日志里甚至看不出异常。
//
// # 为什么可以对所有来源放行
//
// 放行与否看【这个端点靠什么认证】, 不看"它重不重要" (由 Routes 的 CrossOrigin 标明):
//   - 靠请求参数或 Authorization 头认证 (换令牌的 code + PKCE verifier + secret、
//     Bearer 令牌), 或本就是公开数据 → 可以放行, 浏览器不会自动附带这些
//   - 靠 cookie 认证 → 绝不放行, 那等于让任意站点借用用户的 cookie
//
// 关键是【不带 credentials】: 不回 Access-Control-Allow-Credentials,
// 于是浏览器不会在跨源请求上自动附带 cookie —— 联邦状态 cookie 不会被
// 任意站点借用。这也是不能简单地给所有路由加 CORS 的原因: 授权请求与联邦
// 往返依赖 cookie, 给它们开跨源等于自毁 CSRF 防线; 登出是浏览器顶级导航, 不需要。
func CORS(routes Routes, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if routes[r.URL.Path].CrossOrigin {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", "*")
			h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			// MCP-Protocol-Version: MCP 客户端取发现文档、换令牌时带的头, 不在里面预检就不通过
			h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
			// 不列出来, 浏览器里的脚本就读不到这两个头: 认证为什么失败、限流之后多久再来
			h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
			h.Set("Access-Control-Max-Age", "3600")
			// 预检请求就此结束, 不必进业务 handler
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requestTimeout 一个请求最多做多久。
//
// 数据库连接卡住 (不断开、也不回话) 时, 语句会一直等: 没有它, 请求就一直占着连接, 连接池占满之后其余请求也跟着排队。
// 最慢的正常请求是登录回调 (出站调上游), 通常 1-3 秒。提交事务那一步不看 ctx, 归连接的读时限管 (storage.OpenServiceMySQL)。
const requestTimeout = 25 * time.Second

// LimitTime 给请求的 ctx 加时限: 到了时限, 正在做的数据库语句与出站请求被取消, handler 按出错返回。
func LimitTime(timeout time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// maxRequestBody 请求体上限 (64KB)。
// 本服务最大的请求是 token 端点的表单, 实际不过几百字节;
// 没有上限时 ParseForm 会把整个 body 读进内存, 与慢速请求构成资源耗尽面。
const maxRequestBody = 64 << 10

// LimitBody 限制请求体大小。超限时 ParseForm 会返回错误, 由各 handler 转成 400。
func LimitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		}
		next.ServeHTTP(w, r)
	})
}
