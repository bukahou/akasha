package ratelimit

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// EventRejected 超限留痕的事件名 (固定, 便于检索)。
const EventRejected = "ratelimit.rejected"

// 超限日志自身的限速: 平均每秒 1 条, 最多连续 10 条。正被刷的时候每个请求都记一条,
// 日志会跟着被刷爆 (磁盘、采集与费用), 反而淹没别的事件。
const (
	rejectionLogRate  = 1
	rejectionLogBurst = 10
)

// WithRejectionLog 包一层: l 拒绝时记一条 EventRejected (Warn)。
//
// name 是这条限流规则的名字 (进日志的 limit 字段)。日志带上 key —— 来源地址或
// client_id, 都不是秘密。同一请求的请求编号、来源地址由日志 handler 从 ctx 补上。
// 日志本身限速; 被省略的条数记在下一条的 suppressed 里, 不会悄悄丢掉"发生过多少次"。
// logger 为 nil 时用 slog.Default()。
func WithRejectionLog(l Limiter, name string, logger *slog.Logger) Limiter {
	return &loggedLimiter{next: l, name: name, logger: logger, gate: NewLogGate()}
}

type loggedLimiter struct {
	next   Limiter
	name   string
	logger *slog.Logger
	gate   *LogGate
}

func (l *loggedLimiter) Take(ctx context.Context, key string) Decision {
	d := l.next.Take(ctx, key)
	if d.Allowed {
		return d
	}
	if suppressed, ok := l.gate.Pass(); ok {
		logger := l.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(ctx, "请求超出限流", "event", EventRejected, "limit", l.name, "key", key,
			"retry_after", RetryAfterHeader(d.RetryAfter), "suppressed", suppressed)
	}
	return d
}

// LogGate 有节制地放行日志 (平均每秒 1 条、连续最多 10 条), 并数着没放行的条数。
// 被刷的时候每个请求都记一条, 日志会跟着被刷爆; 别处要留同样有节制的痕迹时也用它。
type LogGate struct {
	limiter *rate.Limiter

	mu         sync.Mutex
	suppressed int64
	now        func() time.Time
}

func NewLogGate() *LogGate {
	return &LogGate{limiter: rate.NewLimiter(rejectionLogRate, rejectionLogBurst), now: time.Now}
}

// Pass 这一条能不能记; 能记时返回此前被省略的条数并清零。
func (g *LogGate) Pass() (suppressed int64, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.limiter.AllowN(g.now(), 1) {
		g.suppressed++
		return 0, false
	}
	suppressed, g.suppressed = g.suppressed, 0
	return suppressed, true
}
