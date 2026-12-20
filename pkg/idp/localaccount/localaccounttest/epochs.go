package localaccounttest

import (
	"context"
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
