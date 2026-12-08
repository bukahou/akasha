package server

import (
	"log/slog"
	"net/http"
	"time"
)

// EventAccess 访问日志的事件名 (固定, 便于检索)。
const EventAccess = "http.access"

// maxLoggedPath 访问日志里路径的最大长度: 路径可以由请求方随便写 (404 的那些),
// 不让一条日志被撑得很长。
const maxLoggedPath = 256

// AccessLog 每个请求结束时记一条访问日志 (Info, JSON)。
//
// 字段: method、route (匹配上的路由模式, 没匹配上为空)、path (不带查询串, 超长截断)、
// status、bytes (响应体字节数)、duration_ms; 请求编号与来源地址由日志 handler 从 ctx 补上。
//
// ⛔ 不记查询串、请求头 (Authorization、Cookie)、请求体: /authorize 与上游回调的查询串里
// 有授权码与 state, /token 的请求体里有授权码、refresh 与 client_secret。
//
// 探针 (/healthz、/readyz、/health) 每隔几秒就来一次, 成功时不记, 只记失败的 ——
// 就绪检查失败另有带原因的日志 (见 Health)。
//
// 要放在 WithRequestInfo 里面 (才有请求编号), 并且包住崩溃兜底 (才记得到兜底回的 500)。
func AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &responseRecorder{ResponseWriter: w}
		// defer: handler 一路 panic 出去 (响应已开始后的崩溃会断开连接) 时也记一条
		defer func() {
			status := rec.statusCode()
			if isProbePath(r.URL.Path) && status < http.StatusBadRequest {
				return
			}
			route := ""
			if info := RequestInfoFrom(r.Context()); info != nil {
				route = info.Route
			}
			slog.InfoContext(r.Context(), "HTTP 请求", "event", EventAccess,
				"method", r.Method, "route", route, "path", truncate(r.URL.Path, maxLoggedPath),
				"status", status, "bytes", rec.bytes,
				"duration_ms", float64(time.Since(start).Microseconds())/1000)
		}()
		next.ServeHTTP(rec, r)
	})
}

// isProbePath 健康探针的路径 (Health.Register 注册的那几个)。
func isProbePath(path string) bool {
	switch path {
	case pathLive, pathReady, pathLiveAlias:
		return true
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// responseRecorder 记下状态码与响应体字节数。Unwrap 让 http.ResponseController
// 能找到底下的 ResponseWriter (Flush 等)。
type responseRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	bytes       int64
}

func (w *responseRecorder) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseRecorder) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// statusCode 写出的状态码; 什么都没写时 net/http 回的是 200。
func (w *responseRecorder) statusCode() int {
	if !w.wroteHeader {
		return http.StatusOK
	}
	return w.status
}
