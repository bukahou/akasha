package storage_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// PurgeExpired 是登录路径之外自己跑的 DELETE。WHERE 写错不会报错, 只会把还在用的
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
	const chainLifetime = 90 * 24 * time.Hour
	chainEnded := now.Add(-chainLifetime - op.RefreshRetention - time.Hour) // 这条链的寿命与保留期都结束了
	refreshes := []struct {
		name    string
		expires time.Time
		started time.Time // 零 = 没有起点的旧行
		revoked bool
		purged  bool
	}{
		{"refresh-live", now.Add(24 * time.Hour), time.Time{}, false, false},                       // 在用
		{"refresh-revoked-live", now.Add(24 * time.Hour), time.Time{}, true, false},                // 已撤销但没过期: 仍须挡重放
		{"refresh-within-retention", now.Add(-op.RefreshRetention / 2), time.Time{}, false, false}, // 过期但在保留期内
		{"refresh-past-retention", now.Add(-op.RefreshRetention - time.Hour), time.Time{}, false, true},
		{"refresh-revoked-past", now.Add(-op.RefreshRetention - time.Hour), time.Time{}, true, true}, // 撤销记录也有保留期
		// 有起点的看这条链: 用过的那一张早已过期, 链还没结束就要留着 —— 它再来, 才认得出重放
		{"chain-live-used", now.Add(-30 * 24 * time.Hour), now.Add(-60 * 24 * time.Hour), true, false},
		{"chain-within-retention", now.Add(-op.RefreshRetention / 2), now.Add(-chainLifetime - op.RefreshRetention/2), true, false},
		{"chain-ended", chainEnded.Add(chainLifetime), chainEnded, false, true},
		{"chain-ended-used", chainEnded.Add(30 * 24 * time.Hour), chainEnded, true, true},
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
		row := &op.RefreshToken{
			TokenHash: fmt.Sprintf("%s-r%d", tag, i), FamilyID: tag, UserID: "1",
			ClientID: tag, Scope: "openid", ExpiresAt: rt.expires, Revoked: rt.revoked,
		}
		if !rt.started.IsZero() {
			row.FamilyStartedAt = &rt.started
		}
		if err := optest.SeedRefresh(context.Background(), repo, row); err != nil {
			t.Fatalf("插入 %s 失败: %v", rt.name, err)
		}
	}
	t.Cleanup(func() {
		db.Where("client_id = ?", tag).Delete(&storage.AuthCodeRow{})
		db.Where("client_id = ?", tag).Delete(&storage.RefreshTokenRow{})
	})

	if _, _, err := repo.PurgeExpired(context.Background(), cutoffsAt(t, now, chainLifetime)); err != nil {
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
	if err := optest.SeedRefresh(ctx, repo, &op.RefreshToken{
		TokenHash: tag + "-refresh", FamilyID: tag, UserID: "1", ClientID: tag,
		Scope: "openid", ExpiresAt: time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// 用一个远在未来的 now, 让保留期判据对任何行都成立 —— 最激进的清理
	// (临时库里只有本测试的行, 拨快的时钟删不到别人的数据)
	future := time.Now().Add(10 * 365 * 24 * time.Hour)
	codes, refreshes, err := repo.PurgeExpired(ctx, cutoffsAt(t, future, time.Hour))
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	// 授权码 2 条: 上面登记的, 与换出 refresh 用的那一张 (见 optest.SeedRefresh)
	if codes != 2 || refreshes != 1 {
		t.Fatalf("对照: 清理删了 %d 条授权码、%d 条 refresh, 期望 2 与 1 条", codes, refreshes)
	}

	var n int64
	db.Model(&storage.PairwiseSubRow{}).Where("client_id = ?", tag).Count(&n)
	if n != 1 {
		t.Error("pairwise_subs 的行被清理了 —— 老用户的 /userinfo 将永久失效")
	}
}

// cutoffsAt 清理任务在 now 这一刻、链的总寿命是 lifetime 时交给存储的截止时刻。
func cutoffsAt(t *testing.T, now time.Time, lifetime time.Duration) op.PurgeCutoffs {
	t.Helper()
	return op.PurgeCutoffs{
		CodesExpired:            now.Add(-op.AuthCodeRetention),
		RefreshFamiliesStarted:  now.Add(-lifetime - op.RefreshRetention),
		UndatedRefreshesExpired: now.Add(-op.RefreshRetention),
	}
}

// TestPurgeExpired_分批 行多于一批时照样删完, 该留的一行不少。
func TestPurgeExpired_分批(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	repo := storage.NewGrantStore(db)
	base := time.Now().Add(-365 * 24 * time.Hour).Truncate(time.Second)
	const old = 2300 // 两批多一点
	var codes []storage.AuthCodeRow
	var refreshes []storage.RefreshTokenRow
	for i := range old + 2 {
		at := base.Add(time.Duration(i) * time.Second)
		codes = append(codes, storage.AuthCodeRow{CodeHash: fmt.Sprint("c", i), ClientID: "c", UserID: 1, ExpiresAt: at})
		refreshes = append(refreshes, storage.RefreshTokenRow{TokenHash: fmt.Sprint("dated", i), ClientID: "c", UserID: 1, ExpiresAt: at, FamilyStartedAt: &at},
			storage.RefreshTokenRow{TokenHash: fmt.Sprint("undated", i), ClientID: "c", UserID: 1, ExpiresAt: at})
	}
	if err := db.CreateInBatches(&codes, 500).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.CreateInBatches(&refreshes, 500).Error; err != nil {
		t.Fatal(err)
	}
	cutoff := base.Add(old * time.Second)
	nc, nr, err := repo.PurgeExpired(t.Context(), op.PurgeCutoffs{CodesExpired: cutoff, RefreshFamiliesStarted: cutoff, UndatedRefreshesExpired: cutoff})
	if err != nil || nc != old || nr != 2*old {
		t.Fatalf("删了 %d 与 %d 行 (%v), 期望 %d 与 %d", nc, nr, err, old, 2*old)
	}
	var left []string
	if err := db.Model(&storage.RefreshTokenRow{}).Order("token_hash").Pluck("token_hash", &left).Error; err != nil {
		t.Fatal(err)
	}
	if want := []string{"dated2300", "dated2301", "undated2300", "undated2301"}; !slices.Equal(left, want) {
		t.Errorf("留下的 refresh: %v, 期望 %v", left, want)
	}
}
