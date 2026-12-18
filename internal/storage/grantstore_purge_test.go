package storage_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// PurgeExpired 是本仓唯一的 DELETE。WHERE 写错不会报错, 只会把还在用的
// refresh token 删掉 —— 所有用户在下次刷新时被静默登出, 且无从追溯。
// 这类语句必须对着【真实数据库】验, SQL 方言与时间比较都不能靠推理。
// 开库规则见 storagetest 包 (没配库就失败, -short 才跳过)。
//
// 清理按时间删整张表里的行, 不认测试的标记: 在共用的库上跑, 会删掉别人写入、
// 已过保留期 (或被拨快的时钟判为过期) 的行。所以这几条都在本测试独占的临时库里跑。

// TestPurgeExpired ⭐ 只删过了保留期的, 一行都不能多删。
//
// 布置六行数据横跨保留期两侧, 断言【每一行】的去留 —— 而不只是
// "删掉的条数对不对"。条数对而删错行, 是这类 bug 最典型的形态。
func TestPurgeExpired(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	repo := storage.NewGrantStore(db)

	now := time.Now()
	tag := fmt.Sprintf("purge-test-%d", now.UnixNano())

	// (名字, expires_at, 是否应当被删)
	codes := []struct {
		name    string
		expires time.Time
		purged  bool
	}{
		{"code-live", now.Add(time.Minute), false},                           // 还没过期
		{"code-just-expired", now.Add(-time.Minute), false},                  // 刚过期, 排查还用得上
		{"code-within-retention", now.Add(-op.AuthCodeRetention / 2), false}, // 保留期内
		{"code-past-retention", now.Add(-op.AuthCodeRetention - time.Minute), true},
	}
	refreshes := []struct {
		name    string
		expires time.Time
		revoked bool
		purged  bool
	}{
		{"refresh-live", now.Add(24 * time.Hour), false, false},                       // 在用
		{"refresh-revoked-live", now.Add(24 * time.Hour), true, false},                // 已撤销但没过期: 仍须挡重放
		{"refresh-within-retention", now.Add(-op.RefreshRetention / 2), false, false}, // 过期但在保留期内
		{"refresh-past-retention", now.Add(-op.RefreshRetention - time.Hour), false, true},
		{"refresh-revoked-past", now.Add(-op.RefreshRetention - time.Hour), true, true}, // 撤销记录也有保留期
	}

	for i, c := range codes {
		if err := repo.InsertCode(context.Background(), &op.AuthCode{
			CodeHash: fmt.Sprintf("%s-%d", tag, i), ClientID: tag, UserID: "1",
			RedirectURI: "https://example.test/cb", Scope: "openid", ExpiresAt: c.expires,
		}); err != nil {
			t.Fatalf("插入 %s 失败: %v", c.name, err)
		}
	}
	for i, rt := range refreshes {
		if err := repo.InsertRefresh(context.Background(), &op.RefreshToken{
			TokenHash: fmt.Sprintf("%s-r%d", tag, i), FamilyID: tag, UserID: "1",
			ClientID: tag, Scope: "openid", ExpiresAt: rt.expires, Revoked: rt.revoked,
		}); err != nil {
			t.Fatalf("插入 %s 失败: %v", rt.name, err)
		}
	}
	t.Cleanup(func() {
		db.Where("client_id = ?", tag).Delete(&storage.AuthCodeRow{})
		db.Where("client_id = ?", tag).Delete(&storage.RefreshTokenRow{})
	})

	if _, _, err := repo.PurgeExpired(context.Background(), now.Add(-op.AuthCodeRetention), now.Add(-op.RefreshRetention)); err != nil {
		t.Fatalf("清理失败: %v", err)
	}

	// 逐行核对去留 —— 条数对而删错行是这类 bug 最典型的形态
	for i, c := range codes {
		var n int64
		db.Model(&storage.AuthCodeRow{}).Where("code_hash = ?", fmt.Sprintf("%s-%d", tag, i)).Count(&n)
		if gone := n == 0; gone != c.purged {
			verb := map[bool]string{true: "被删了", false: "还在"}
			t.Errorf("%s %s, 期望%s", c.name, verb[gone], verb[c.purged])
		}
	}
	for i, rt := range refreshes {
		var n int64
		db.Model(&storage.RefreshTokenRow{}).Where("token_hash = ?", fmt.Sprintf("%s-r%d", tag, i)).Count(&n)
		if gone := n == 0; gone != rt.purged {
			verb := map[bool]string{true: "被删了", false: "还在"}
			t.Errorf("%s %s, 期望%s\n  删掉在用的 refresh = 所有用户下次刷新时被静默登出", rt.name, verb[gone], verb[rt.purged])
		}
	}
}

// TestPurgeExpired_LeavesPairwiseSubsAlone pairwise_subs 绝不能被清理。
//
// 它是 /userinfo 的反查表, 与 token 生命周期无关 ——
// 删掉等于让老用户的 userinfo 永久失效 (sub 是单向哈希, 反推不回来)。
func TestPurgeExpired_LeavesPairwiseSubsAlone(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	repo := storage.NewGrantStore(db)
	ctx := context.Background()

	tag := fmt.Sprintf("purge-sub-%d", time.Now().UnixNano())
	if err := repo.RecordPairwiseSub(ctx, tag, tag, "1"); err != nil {
		t.Fatalf("登记映射失败: %v", err)
	}
	// 映射登记于十年前: 按时间判断去留的清理, 对它也会成立
	if err := db.Model(&storage.PairwiseSubRow{}).Where("client_id = ?", tag).
		Update("created_at", time.Now().Add(-10*365*24*time.Hour)).Error; err != nil {
		t.Fatalf("改登记时刻失败: %v", err)
	}
	// 对照: 同一库里还有一条授权码与一条 refresh, 下面的清理必须把它们删掉 ——
	// 否则"映射还在"可能只是因为清理什么都没做
	if err := repo.InsertCode(ctx, &op.AuthCode{
		CodeHash: tag + "-code", ClientID: tag, UserID: "1",
		RedirectURI: "https://example.test/cb", Scope: "openid", ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertRefresh(ctx, &op.RefreshToken{
		TokenHash: tag + "-refresh", FamilyID: tag, UserID: "1", ClientID: tag,
		Scope: "openid", ExpiresAt: time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 用一个远在未来的 now, 让保留期判据对任何行都成立 —— 最激进的清理
	// (临时库里只有本测试的行, 拨快的时钟删不到别人的数据)
	future := time.Now().Add(10 * 365 * 24 * time.Hour)
	codes, refreshes, err := repo.PurgeExpired(ctx, future.Add(-op.AuthCodeRetention), future.Add(-op.RefreshRetention))
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if codes != 1 || refreshes != 1 {
		t.Fatalf("对照: 清理删了 %d 条授权码、%d 条 refresh, 期望各 1 条", codes, refreshes)
	}

	var n int64
	db.Model(&storage.PairwiseSubRow{}).Where("client_id = ?", tag).Count(&n)
	if n != 1 {
		t.Error("pairwise_subs 的行被清理了 —— 老用户的 /userinfo 将永久失效")
	}
}
