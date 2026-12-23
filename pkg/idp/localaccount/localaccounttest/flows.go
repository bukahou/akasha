package localaccounttest

import (
	"bytes"
	"context"
	"strings"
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
	{"值逐字节存取 (不是文字); 空值取得到", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		every := make([]byte, 0, 512)
		for i := range 256 {
			every = append(every, byte(i), byte(255-i))
		}
		for _, v := range [][]byte{every, {0}, {0xff, 0xfe}, {}} {
			if err := s.PutFlow(ctx, "k", v, time.Minute); err != nil {
				return failf("存 %d 字节: %v", len(v), err)
			}
			if got, found, err := s.TakeFlow(ctx, "k"); err != nil || !found || !bytes.Equal(got, v) {
				return failf("存 %d 字节、取回 %d 字节 (%v, %v): 按文字存会改坏流程状态", len(v), len(got), found, err)
			}
		}
		return nil
	}},
	{"最长的键 (128 字节) 存得下, 只差最后一个字节的是两条", func(ctx context.Context, s localaccount.FlowStore, _ *Clock) error {
		long := strings.Repeat("k", localaccount.MaxFlowKeyBytes-1)
		for _, end := range []string{"a", "b"} {
			if err := s.PutFlow(ctx, long+end, []byte(end), time.Minute); err != nil {
				return err
			}
		}
		for _, end := range []string{"a", "b"} {
			if v, found, err := s.TakeFlow(ctx, long+end); err != nil || !found || string(v) != end {
				return failf("长键取回 %q (%v, %v), 期望 %q", v, found, err, end)
			}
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
