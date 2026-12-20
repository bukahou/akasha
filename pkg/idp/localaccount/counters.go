package localaccount

import (
	"context"
	"time"
)

// codeFailureCounter 码校验失败的跨重发累计, 记在计数存储的 CounterCodeFailures 维度。
type codeFailureCounter struct{ store CounterStore }

func (c codeFailureCounter) PeekFailures(ctx context.Context, key string) (int, time.Time, error) {
	st, err := c.store.PeekCounter(ctx, CounterCodeFailures, key)
	return st.Count, st.FirstFailAt, err
}

func (c codeFailureCounter) BumpFailures(ctx context.Context, key string, now time.Time) (int, error) {
	st, err := c.store.BumpCounter(ctx, CounterCodeFailures, key, now)
	return st.Count, err
}

func (c codeFailureCounter) ResetFailures(ctx context.Context, key string) error {
	return c.store.ResetCounter(ctx, CounterCodeFailures, key)
}
