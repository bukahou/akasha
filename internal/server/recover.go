package server

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"runtime/debug"
)

// EventPanic handler 崩溃 (panic) 的事件名 (固定, 便于检索)。
const EventPanic = "http.panic"

// Recover 崩溃兜底: handler panic 时记一条带堆栈的 Error 日志 (请求编号由日志 handler 补上),
// 回 500。
//
// 不兜底时 net/http 自己也会接住 panic, 但它往标准错误写一段纯文本堆栈、直接断开连接 ——
// 与 JSON 日志混在一起没法检索, 也对不上是哪个请求; 浏览器看到的是连接被重置。
//
// 响应头已经写出去时改不了状态码: 只能断开连接 (panic(http.ErrAbortHandler)),
// 让对方知道这个响应不完整 —— 继续把半截响应当成完整的结束, 对方可能把它当真。
// http.ErrAbortHandler 本身是有意的中止, 原样往外抛, 不当成崩溃记。
//
// 回 500 之前把响应头恢复成进入本层时的样子: handler 在崩溃前可能已经设了
// Location、Set-Cookie、Content-Type 这类只属于正常响应的头。所以本层要放在安全头、
// CORS 之内 (它们设的头保留), 路由与业务 handler 之外。
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		before := w.Header().Clone()
		tw := &headerTracker{ResponseWriter: w}
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			if p == http.ErrAbortHandler {
				panic(p)
			}
			slog.ErrorContext(r.Context(), "处理请求时发生 panic", "event", EventPanic,
				"panic", fmt.Sprint(p), "stack", string(debug.Stack()), "response_started", tw.wroteHeader)
			if tw.wroteHeader {
				panic(http.ErrAbortHandler)
			}
			h := w.Header()
			clear(h)
			maps.Copy(h, before)
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal server error"))
		}()
		next.ServeHTTP(tw, r)
	})
}

// headerTracker 记下响应头是否已经写出 (写出之后就改不了状态码)。
type headerTracker struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *headerTracker) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *headerTracker) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

func (w *headerTracker) Unwrap() http.ResponseWriter { return w.ResponseWriter }
