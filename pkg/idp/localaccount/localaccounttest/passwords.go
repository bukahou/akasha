package localaccounttest

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// PasswordFixture 口令存储的契约要的东西: 被测的实现, 与在它的表里建一个 (还没有口令的) 账号的办法。
type PasswordFixture struct {
	Store localaccount.PasswordStore
	// Seed 建一个没有口令的账号。
	Seed func(ctx context.Context) (account.UserID, error)
}

// RunPasswordStore 口令存储 (PasswordStore) 的契约。factory 每个子测试调一次, 返回一张干净的表。
// 哈希串在这里只是不透明的值 (契约不算哈希)。
func RunPasswordStore(t *testing.T, factory func(t *testing.T) PasswordFixture) {
	t.Helper()
	run(t, passwordCases, func(t *testing.T, _ *Clock) PasswordFixture { return factory(t) })
}

type passwordCase = storeCase[PasswordFixture]

var passwordCases = []passwordCase{
	{"没有口令、空编号: 空记录且无错", func(ctx context.Context, f PasswordFixture, _ *Clock) error {
		id, err := f.Seed(ctx)
		if err != nil {
			return err
		}
		for _, uid := range []account.UserID{id, ""} {
			rec, err := f.Store.LoadPassword(ctx, uid)
			if err != nil || rec != (localaccount.PasswordRecord{}) {
				return failf("编号 %q: 应为空记录且无错, 得到 %+v (%v) —— 登录名找不到人时库用空编号读一次", uid, rec, err)
			}
		}
		return nil
	}},
	{"Save 之后 Load 原样取回 (修改时刻到秒)", func(ctx context.Context, f PasswordFixture, _ *Clock) error {
		id, err := f.Seed(ctx)
		if err != nil {
			return err
		}
		want := localaccount.PasswordRecord{Hash: "$argon2id$opaque-1", MustChange: true, ChangedAt: Base}
		if err := f.Store.SavePassword(ctx, id, want); err != nil {
			return err
		}
		got, err := f.Store.LoadPassword(ctx, id)
		if err != nil || got.Hash != want.Hash || !got.MustChange || !sameSecond(got.ChangedAt, Base) {
			return failf("取回的记录 %+v (%v), 写入的是 %+v", got, err, want)
		}
		return nil
	}},
	{"UpgradePasswordHash 只在存的仍是旧哈希时换, 不动 MustChange 与修改时刻", func(ctx context.Context, f PasswordFixture, _ *Clock) error {
		id, err := f.Seed(ctx)
		if err != nil {
			return err
		}
		if err := f.Store.SavePassword(ctx, id, localaccount.PasswordRecord{Hash: "old", MustChange: true, ChangedAt: Base}); err != nil {
			return err
		}
		// 校验之后、写回之前本人改了口令
		if err := f.Store.SavePassword(ctx, id, localaccount.PasswordRecord{Hash: "changed", ChangedAt: Base}); err != nil {
			return err
		}
		if ok, err := f.Store.UpgradePasswordHash(ctx, id, "old", "upgraded-old"); err != nil || ok {
			return failf("存的已不是旧哈希, 升级应不写 (false), 得到 (%v, %v): 旧口令会被写回去", ok, err)
		}
		if got, _ := f.Store.LoadPassword(ctx, id); got.Hash != "changed" {
			return failf("并发的改口令被升级覆盖了: %+v", got)
		}
		if err := f.Store.SavePassword(ctx, id, localaccount.PasswordRecord{Hash: "legacy", MustChange: true, ChangedAt: Base}); err != nil {
			return err
		}
		if ok, err := f.Store.UpgradePasswordHash(ctx, id, "legacy", "current"); err != nil || !ok {
			return failf("存的仍是旧哈希, 升级应写 (true), 得到 (%v, %v)", ok, err)
		}
		got, err := f.Store.LoadPassword(ctx, id)
		if err != nil || got.Hash != "current" || !got.MustChange || !sameSecond(got.ChangedAt, Base) {
			return failf("升级之后 %+v (%v): 只换哈希, MustChange 与修改时刻不动", got, err)
		}
		if err := f.Store.RemovePassword(ctx, id); err != nil {
			return err
		}
		if ok, err := f.Store.UpgradePasswordHash(ctx, id, "current", "again"); err != nil || ok {
			return failf("口令已去掉, 升级应不写, 得到 (%v, %v)", ok, err)
		}
		return nil
	}},
	{"RemovePassword 幂等, 用户不存在时也无错", func(ctx context.Context, f PasswordFixture, _ *Clock) error {
		id, err := f.Seed(ctx)
		if err != nil {
			return err
		}
		if err := f.Store.SavePassword(ctx, id, localaccount.PasswordRecord{Hash: "h", ChangedAt: Base}); err != nil {
			return err
		}
		for range 2 {
			if err := f.Store.RemovePassword(ctx, id); err != nil {
				return failf("去掉口令 (第二次是重跑): %v", err)
			}
		}
		if got, err := f.Store.LoadPassword(ctx, id); err != nil || got.Hash != "" {
			return failf("去掉之后还有口令: %+v (%v)", got, err)
		}
		if err := f.Store.RemovePassword(ctx, "localaccounttest-no-such-user"); err != nil {
			return failf("用户不存在时应无错 (注销失败之后重跑会走到): %v", err)
		}
		return nil
	}},
}
