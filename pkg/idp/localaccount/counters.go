package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
)

// codeFailureCounter 码校验失败的跨重发累计, 记在计数存储的 CounterCodeFailures 维度。固定窗口 (Codes.FailureWindow),
// 一段接一段地排、不清零 (attempts.BumpInWindow): 窗口刚过时并发的猜码不会互相清掉对方的计数。
type codeFailureCounter struct {
	store  CounterStore
	window time.Duration
}

func (c codeFailureCounter) BumpFailures(ctx context.Context, key string, now time.Time) (int, error) {
	w, err := attempts.BumpInWindow(ctx, c.store, CounterCodeFailures, key, c.window, now)
	return w.Count, err
}

func (c codeFailureCounter) ResetFailures(ctx context.Context, key string) error {
	return c.store.ResetCounter(ctx, CounterCodeFailures, key)
}
