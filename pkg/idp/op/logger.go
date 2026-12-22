package op

import "log/slog"

// Option 构造 Service、Grants、Janitor 时的可选项。
type Option func(*options)

type options struct {
	logger *slog.Logger
	reuse  RefreshReuse
}

// WithLogger 日志写进 l。不给 (或给 nil) 时用写日志那一刻的 slog.Default()。
func WithLogger(l *slog.Logger) Option {
	return func(o *options) { o.logger = l }
}

func collectOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// orDefault nil 时返回 slog.Default() (在写日志那一刻取, 进程换了默认 logger 也跟得上)。
func orDefault(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.Default()
	}
	return l
}

func (h *Handler) log() *slog.Logger { return orDefault(h.logger) }
func (s *Service) log() *slog.Logger { return orDefault(s.logger) }
func (g *Grants) log() *slog.Logger  { return orDefault(g.logger) }
func (j *Janitor) log() *slog.Logger { return orDefault(j.logger) }
