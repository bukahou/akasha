package federation

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
)

// 宿主 (akasha 外壳) 提供、本包测试要用到的几样东西的替身: 请求编号与来源地址、把它们补进日志的
// handler、/readyz。真实的实现在外壳的 internal/server, 库里引用不到; 外壳有它们自己的测试。
// 这里只复现被测代码依赖的那一点: 请求的 ctx 里有编号与来源地址; 就绪检查里上游是非必需项。

// requestIDHeader 响应里带回请求编号的头 (与外壳相同)。
const requestIDHeader = "X-Request-Id"

type requestInfoKey struct{}

type requestInfo struct{ id, clientIP string }

// withRequestInfo 外壳全局中间件里「请求编号与来源地址」那一层的替身: 每个请求一个编号
// (响应头带回), 来源地址取连接的对端, 两者放进请求的 ctx。
func withRequestInfo(next http.Handler) http.Handler {
	var n atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		info := requestInfo{id: fmt.Sprintf("test-request-%d", n.Add(1)), clientIP: host}
		w.Header().Set(requestIDHeader, info.id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestInfoKey{}, info)))
	})
}

// ctxLogHandler 外壳日志 handler 的替身: 用带 ctx 的写法记的日志, 补上 ctx 里的请求编号与来源地址。
type ctxLogHandler struct{ next slog.Handler }

func (h ctxLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h ctxLogHandler) Handle(ctx context.Context, rec slog.Record) error {
	if info, ok := ctx.Value(requestInfoKey{}).(requestInfo); ok {
		rec = rec.Clone()
		rec.AddAttrs(slog.String("request_id", info.id), slog.String("client_ip", info.clientIP))
	}
	return h.next.Handle(ctx, rec)
}

func (h ctxLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return ctxLogHandler{next: h.next.WithAttrs(attrs)}
}

func (h ctxLogHandler) WithGroup(name string) slog.Handler {
	return ctxLogHandler{next: h.next.WithGroup(name)}
}

// readiness 外壳就绪检查的替身, 挂法与装配处相同: 数据库 (必需, 这里恒通过) + 上游 (非必需)。
// 响应与外壳的 /readyz 相同: 都通过是 200 "ready"; 只有非必需项没通过时仍是 200, 标明是哪一项。
func readiness(p *OIDCProvider) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		body := "ready"
		if p.Ready() != nil {
			body += " (degraded: upstream-" + p.Name() + ")"
		}
		_, _ = w.Write([]byte(body))
	})
	return mux
}
