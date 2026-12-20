package localaccounttest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// RunFlowStore 流程状态存储的契约。factory 拿到的时钟要交给实现 (过期按它算)。
func RunFlowStore(t *testing.T, factory func(t *testing.T, clock *Clock) localaccount.FlowStore) {
	t.Helper()
	run(t, flowCases, factory)
}

var flowCases = []storeCase[localaccount.FlowStore]{
	{"Take 取出并删除: 只能取一次", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		if err := s.PutFlow(ctx, "k", []byte("v1"), time.Minute); err != nil {
			return err
		}
		v, found, err := s.TakeFlow(ctx, "k")
		if err != nil || !found || !bytes.Equal(v, []byte("v1")) {
			return failf("第一次取: (%q, %v, %v)", v, found, err)
		}
		if _, found, err := s.TakeFlow(ctx, "k"); err != nil || found {
			return failf("第二次又取到了 (%v, %v): 流程能走两遍", found, err)
		}
		return nil
	}},
	{"没有的键: found 为 false 且无错", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		if _, found, err := s.TakeFlow(ctx, "nobody"); found || err != nil {
			return failf("得到 (%v, %v)", found, err)
		}
		return nil
	}},
	{"同键覆盖", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		if err := s.PutFlow(ctx, "k", []byte("a"), time.Minute); err != nil {
			return err
		}
		if err := s.PutFlow(ctx, "k", []byte("b"), time.Minute); err != nil {
			return err
		}
		if v, _, _ := s.TakeFlow(ctx, "k"); !bytes.Equal(v, []byte("b")) {
			return failf("应取到后写的, 得到 %q", v)
		}
		return nil
	}},
	{"并发取同一个键只有一方取到", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		if err := s.PutFlow(ctx, "k", []byte("v"), time.Minute); err != nil {
			return err
		}
		wins := make(chan struct{}, 32)
		if err := parallel(32, func(int) error {
			_, found, err := s.TakeFlow(ctx, "k")
			if found {
				wins <- struct{}{}
			}
			return err
		}); err != nil {
			return err
		}
		if len(wins) != 1 {
			return failf("并发 32 次取同一个键成功了 %d 次", len(wins))
		}
		return nil
	}},
	{"过期之后取不到", func(ctx context.Context, s localaccount.FlowStore, clock *Clock) error {
		if err := s.PutFlow(ctx, "k", []byte("v"), 10*time.Minute); err != nil {
			return err
		}
		clock.Advance(10*time.Minute + time.Second)
		if _, found, err := s.TakeFlow(ctx, "k"); err != nil || found {
			return failf("过期之后还取到了 (%v, %v)", found, err)
		}
		return nil
	}},
	{"Purge 删掉过期的, 幂等", func(ctx context.Context, s localaccount.FlowStore, clock *Clock) error {
		if err := s.PutFlow(ctx, "old", []byte("v"), time.Minute); err != nil {
			return err
		}
		if err := s.PutFlow(ctx, "new", []byte("v"), time.Hour); err != nil {
			return err
		}
		clock.Advance(10 * time.Minute)
		if n, err := s.PurgeFlows(ctx, clock.Now()); err != nil || n != 1 {
			return failf("应删 1 条, 得到 (%d, %v)", n, err)
		}
		if n, err := s.PurgeFlows(ctx, clock.Now()); err != nil || n != 0 {
			return failf("再删应为 0, 得到 (%d, %v)", n, err)
		}
		if _, found, _ := s.TakeFlow(ctx, "new"); !found {
			return failf("没过期的被删了")
		}
		return nil
	}},
}
