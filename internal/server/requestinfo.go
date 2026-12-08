package server

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/netip"
)

// RequestIDHeader 响应里带回请求编号的头。用户或下游报问题时给出它, 就能在日志里找到这次请求。
const RequestIDHeader = "X-Request-Id"

// RequestInfo 一次请求的上下文: 请求编号、来源地址、匹配上的路由。
//
// 由 WithRequestInfo 放进 ctx; 日志 handler (NewContextLogHandler) 从 ctx 取出,
// 加进同一请求里的每一条日志 —— 业务代码只要用带 ctx 的日志写法 (slog.InfoContext 等),
// 不必自己带这些字段。
type RequestInfo struct {
	// ID 请求编号: 每个请求在入口生成一个 (不采信请求方带来的编号, 见 WithRequestInfo)
	ID string
	// Source 来源地址: 连接的对端地址, 或按配置从可信代理的请求头里取 (见 TrustedProxy)。
	// 取不到时是零值
	Source netip.Addr
	// Route 匹配上的路由模式 (如 "POST /token")。路由之后才有, 没匹配上时为空
	Route string

	// TraceID、SpanID 这次请求的追踪编号 (十六进制)。有被采样的追踪时由追踪那一层填写,
	// 否则为空; 日志 handler 有值时补上 trace_id、span_id。
	TraceID, SpanID string
	// OnRoute 路由之后要通知的人 (追踪那一层用它把路由模式写进 span); nil = 不通知。
	// 本包不认识追踪, 只负责在路由之后调用它。
	OnRoute func(pattern string)
}

type requestInfoKey struct{}

// RequestInfoFrom 取出 ctx 里的请求上下文; 不在请求里 (后台任务等) 时返回 nil。
func RequestInfoFrom(ctx context.Context) *RequestInfo {
	info, _ := ctx.Value(requestInfoKey{}).(*RequestInfo)
	return info
}

// WithRequestInfo 给每个请求生成编号、解析来源地址, 放进 ctx, 并把编号写进响应头。
// proxy 为 nil 时来源地址就是连接的对端地址。
//
// 不采信请求方带来的 X-Request-Id: 它可以随便编, 采信了就能往日志里写任意内容、
// 或者故意与别的请求撞号, 让事后追查对不上。要与入口 (反向代理、CDN) 的日志对上,
// 用入口自己的编号另行比对。
func WithRequestInfo(proxy *TrustedProxy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &RequestInfo{ID: rand.Text(), Source: proxy.SourceAddress(r)}
		w.Header().Set(RequestIDHeader, info.ID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info)))
	})
}

// RecordRoute 包在路由器 (ServeMux) 外面: 路由之后把匹配上的路由模式记进请求上下文,
// 访问日志与追踪用它代替原始路径。
//
// 不在外层中间件里直接读 r.Pattern: ServeMux 只在它收到的那个 *http.Request 上设置
// Pattern, 中间任何一层用 r.WithContext 换过请求, 外层就读不到。
func RecordRoute(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if info := RequestInfoFrom(r.Context()); info != nil {
			// defer: handler panic 时也记下 (ServeMux 在调用 handler 之前已设好 Pattern)
			defer func() {
				info.Route = r.Pattern
				if info.OnRoute != nil && r.Pattern != "" {
					info.OnRoute(r.Pattern)
				}
			}()
		}
		mux.ServeHTTP(w, r)
	})
}
