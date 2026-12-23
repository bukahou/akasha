package localaccounttest

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// RunEpochStore 吊销纪元存储的契约。
func RunEpochStore(t *testing.T, factory func(t *testing.T) localaccount.EpochStore) {
	t.Helper()
	run(t, epochCases, func(t *testing.T, _ *Clock) localaccount.EpochStore { return factory(t) })
}

var epochCases = []storeCase[localaccount.EpochStore]{
	{"没有纪元: found 为 false 且无错", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		if _, found, err := s.LoadEpoch(ctx, "u1"); found || err != nil {
			return failf("得到 (%v, %v)", found, err)
		}
		return nil
	}},
	{"推进之后读到 (秒精度)", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		if err := s.AdvanceEpoch(ctx, "u1", Base); err != nil {
			return err
		}
		e, found, err := s.LoadEpoch(ctx, "u1")
		if err != nil || !found || !sameSecond(e, Base) {
			return failf("得到 (%v, %v, %v)", e, found, err)
		}
		return nil
	}},
	{"只前进不后退", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		late := Base.Add(10 * time.Second)
		if err := s.AdvanceEpoch(ctx, "u1", late); err != nil {
			return err
		}
		if err := s.AdvanceEpoch(ctx, "u1", Base); err != nil {
			return err
		}
		if e, _, _ := s.LoadEpoch(ctx, "u1"); !sameSecond(e, late) {
			return failf("纪元被往回拨到了 %v: 一批本该失效的令牌复活了", e)
		}
		return nil
	}},
	{"不足一秒的纪元不往早里截", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		at := Base.Add(700 * time.Millisecond)
		if err := s.AdvanceEpoch(ctx, "u1", at); err != nil {
			return err
		}
		if e, found, err := s.LoadEpoch(ctx, "u1"); err != nil || !found || e.Before(at) || e.After(at.Add(time.Second)) {
			return failf("推到 %v, 读回 %v (%v, %v): 早于它的话, 同一秒里签的令牌逃过吊销", at, e, found, err)
		}
		return nil
	}},
	{"并发推进之后是最晚的那个", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		const n = 32
		for round := range 5 {
			key := "hot" + strconv.Itoa(round)
			if err := parallel(n, func(i int) error { return s.AdvanceEpoch(ctx, key, Base.Add(time.Duration(i)*time.Minute)) }); err != nil {
				return err
			}
			if e, _, err := s.LoadEpoch(ctx, key); err != nil || !sameSecond(e, Base.Add((n-1)*time.Minute)) {
				return failf("并发推进之后是 %v (%v), 期望最晚的 %v: 先读再写会把纪元往回拨, 已吊销的令牌复活", e, err, Base.Add((n-1)*time.Minute))
			}
		}
		return nil
	}},
	{"最长的键 (128 字节) 存得下, 只差最后一个字节的是两个", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		long := strings.Repeat("u", localaccount.MaxEpochKeyBytes-1)
		if err := s.AdvanceEpoch(ctx, long+"a", Base); err != nil {
			return err
		}
		if _, found, err := s.LoadEpoch(ctx, long+"b"); err != nil || found {
			return failf("另一个长键读到了纪元 (%v, %v)", found, err)
		}
		if e, found, err := s.LoadEpoch(ctx, long+"a"); err != nil || !found || !sameSecond(e, Base) {
			return failf("长键取不回: (%v, %v, %v)", e, found, err)
		}
		return nil
	}},
	{"用户之间、用户与全站纪元 (空键) 互不影响", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		if err := s.AdvanceEpoch(ctx, "", Base); err != nil {
			return failf("全站纪元的键是空串, 必须能存: %v", err)
		}
		if err := s.AdvanceEpoch(ctx, "u1", Base.Add(time.Hour)); err != nil {
			return err
		}
		if _, found, _ := s.LoadEpoch(ctx, "u2"); found {
			return failf("u2 没吊销过却读到了纪元")
		}
		if e, found, _ := s.LoadEpoch(ctx, ""); !found || !sameSecond(e, Base) {
			return failf("全站纪元被用户的纪元改了: %v", e)
		}
		return nil
	}},
	{"Purge 删掉早于界限的, 幂等", func(ctx context.Context, s localaccount.EpochStore, _ *Clock) error {
		if err := s.AdvanceEpoch(ctx, "old", Base); err != nil {
			return err
		}
		if err := s.AdvanceEpoch(ctx, "new", Base.Add(2*time.Hour)); err != nil {
			return err
		}
		if n, err := s.PurgeEpochs(ctx, Base.Add(time.Hour)); err != nil || n != 1 {
			return failf("应删 1 条, 得到 (%d, %v)", n, err)
		}
		if n, err := s.PurgeEpochs(ctx, Base.Add(time.Hour)); err != nil || n != 0 {
			return failf("再删应为 0, 得到 (%d, %v)", n, err)
		}
		if _, found, _ := s.LoadEpoch(ctx, "new"); !found {
			return failf("没到界限的被删了")
		}
		return nil
	}},
}
