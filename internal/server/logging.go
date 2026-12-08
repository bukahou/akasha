package server

import (
	"context"
	"log"
	"log/slog"
)

// NewContextLogHandler 包一层日志 handler: 日志的 ctx 来自一次请求时, 给这条日志加上
// request_id (请求编号) 与 client_ip (来源地址)。
//
// 有被采样的追踪时另加 trace_id、span_id (见 RequestInfo)。
//
// 业务代码只要用带 ctx 的写法 (slog.InfoContext(ctx, …) 等), 同一请求的全部日志
// —— 访问日志、安全事件、错误 —— 都带着同一个请求编号, 不必逐处传字段。
// 不在请求里的日志 (启动、后台任务) 原样输出。
func NewContextLogHandler(next slog.Handler) slog.Handler {
	return contextLogHandler{next: next}
}

type contextLogHandler struct {
	next slog.Handler
}

func (h contextLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h contextLogHandler) Handle(ctx context.Context, rec slog.Record) error {
	if info := RequestInfoFrom(ctx); info != nil {
		rec = rec.Clone()
		rec.AddAttrs(slog.String("request_id", info.ID), slog.String("client_ip", addrString(info)))
		if info.TraceID != "" {
			rec.AddAttrs(slog.String("trace_id", info.TraceID), slog.String("span_id", info.SpanID))
		}
	}
	return h.next.Handle(ctx, rec)
}

func (h contextLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextLogHandler{next: h.next.WithAttrs(attrs)}
}

func (h contextLogHandler) WithGroup(name string) slog.Handler {
	return contextLogHandler{next: h.next.WithGroup(name)}
}

// addrString 来源地址的文字形式; 取不到时为空串。
func addrString(info *RequestInfo) string {
	if !info.Source.IsValid() {
		return ""
	}
	return info.Source.String()
}

// NewErrorLog 给 http.Server.ErrorLog 用的 logger: net/http 自己的错误 (握手失败、
// 读请求出错、重复写响应头等) 以 Warn 级别、经 handler 输出成与其余日志相同的 JSON。
//
// 不设时 net/http 写进标准库 log 包 —— slog.SetDefault 之后它也会变成 JSON, 但级别是
// Info, 混在正常日志里看不出是错误。
func NewErrorLog(handler slog.Handler) *log.Logger {
	return slog.NewLogLogger(handler, slog.LevelWarn)
}
