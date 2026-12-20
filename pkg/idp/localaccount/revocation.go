package localaccount

import (
	"context"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
)

// RevocationChecker 判定一张 access 令牌是否已被吊销: iat 早于这个用户的纪元或全站纪元 (取较晚者) 即失效。
// 只要 EpochStore: 只验令牌的进程 (网关) 不要用户库、不要发信, 与签发进程读同一个后端。
//
// 查不了时放行 (fail-open: 存储抖动不能变成全站掉线) 并发可计数的降级事件 session.revocation_check_unavailable;
// 「没有纪元」是绝大多数请求的正常状态, 不发事件。
type RevocationChecker struct {
	epochs  EpochStore
	events  audit.Observer
	logger  *slog.Logger
	timeout time.Duration
	// quiet 没接纪元时不发降级事件 (应用每次请求都从库核对会话, 纪元本来就不是它的防线)
	quiet bool
}

// RevocationOption 配置 RevocationChecker。
type RevocationOption func(*RevocationChecker)

// WithRevocationEvents 降级事件交给它。
func WithRevocationEvents(o audit.Observer) RevocationOption {
	return func(c *RevocationChecker) { c.events = o }
}

// WithRevocationLogger 观察者 panic 时写日志用。
func WithRevocationLogger(l *slog.Logger) RevocationOption {
	return func(c *RevocationChecker) { c.logger = l }
}

// WithRevocationTimeout 一次判定读纪元的超时 (默认 300 毫秒, 不重试: 存储挂掉时慢比放行更危险)。
func WithRevocationTimeout(d time.Duration) RevocationOption {
	return func(c *RevocationChecker) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithSessionsCheckedPerRequest 应用每次请求都从库里核对会话: 没接纪元 (epochs 为 nil) 时不算降级, 不发事件。
func WithSessionsCheckedPerRequest() RevocationOption {
	return func(c *RevocationChecker) { c.quiet = true }
}

// defaultRevocationTimeout 读纪元的默认超时。
const defaultRevocationTimeout = 300 * time.Millisecond

// NewRevocationChecker 构造。epochs 为 nil 时永远放行, 且每次判定发一条降级事件 (除非 WithSessionsCheckedPerRequest):
// 没接纪元时改口令、踢人之后已签出的 access 只靠有效期兜底, 这件事要看得见。
func NewRevocationChecker(epochs EpochStore, opts ...RevocationOption) *RevocationChecker {
	c := &RevocationChecker{epochs: epochs, timeout: defaultRevocationTimeout}
	for _, o := range opts {
		o(c)
	}
	return c
}

// RevocationChecker 用这个模块的 Epochs、Events、Logger 与 SessionsCheckedPerRequest 构造的判定器
// (与签发同一个进程时用它; 别的进程用 NewRevocationChecker)。
func (a *Accounts) RevocationChecker(opts ...RevocationOption) *RevocationChecker {
	base := []RevocationOption{WithRevocationEvents(a.cfg.Events), WithRevocationLogger(a.cfg.Logger)}
	if a.cfg.SessionsCheckedPerRequest {
		base = append(base, WithSessionsCheckedPerRequest())
	}
	return NewRevocationChecker(a.cfg.Epochs, append(base, opts...)...)
}

// IsRevoked userID 的一张 iat 为 issuedAt 的令牌此刻是否已被吊销。userID 为空 (令牌里没有用户) 时一律算吊销。
func (c *RevocationChecker) IsRevoked(ctx context.Context, userID account.UserID, issuedAt time.Time) bool {
	if userID == "" {
		return true
	}
	if c.epochs == nil {
		if !c.quiet {
			c.emit(ctx, audit.Event{Kind: audit.SessionRevocationCheckUnavailable, UserID: userID, Detail: "没有配置吊销纪元"})
		}
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	revoked, err := session.Check(ctx, c.epochs, string(userID), issuedAt)
	if err != nil {
		c.emit(ctx, audit.Event{Kind: audit.SessionRevocationCheckUnavailable, UserID: userID, Detail: err.Error()})
	}
	return revoked
}

func (c *RevocationChecker) emit(ctx context.Context, e audit.Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	audit.Notify(context.WithoutCancel(ctx), c.logger, c.events, e)
}
