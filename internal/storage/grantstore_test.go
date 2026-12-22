package storage_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// GrantStore 的几个方法 (RevokeFamily 的返回条数、旧版本写的行) 对着真实数据库验。
// 原子消费、重放判定与整族撤销是判定 (op.Grants) 与存储合起来的契约,
// 在 grantstore_contract_test.go 里与内存实现跑同一组测试 (optest 包)。

// seedFixture 造一条 code + 同家族的两条 refresh, 返回明文凭证。
// familyID 就是 code 的 hash —— 与生产完全一致的家族关系。
func seedFixture(t *testing.T, db *gorm.DB, repo *storage.GrantStore) (code string, refreshes []string, tag string) {
	t.Helper()
	tag = fmt.Sprintf("repo-test-%d", time.Now().UnixNano())
	code = tag + "-code"
	familyID := op.HashOpaque(code)

	if err := repo.InsertCode(context.Background(), &op.AuthCode{
		CodeHash: familyID, ClientID: tag, UserID: "1",
		RedirectURI: "https://example.test/cb", Scope: "openid",
		ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("插入 code 失败: %v", err)
	}
	for i := range 2 {
		rt := fmt.Sprintf("%s-refresh-%d", tag, i)
		refreshes = append(refreshes, rt)
		if err := optest.SeedRefresh(context.Background(), repo, &op.RefreshToken{
			TokenHash: op.HashOpaque(rt), FamilyID: familyID, UserID: "1",
			ClientID: tag, Scope: "openid", ExpiresAt: time.Now().Add(24 * time.Hour),
		}); err != nil {
			t.Fatalf("插入 refresh 失败: %v", err)
		}
	}
	t.Cleanup(func() {
		db.Where("client_id = ?", tag).Delete(&storage.AuthCodeRow{})
		db.Where("client_id = ?", tag).Delete(&storage.RefreshTokenRow{})
	})
	return code, refreshes, tag
}

func countRevoked(t *testing.T, db *gorm.DB, tag string) int64 {
	t.Helper()
	var n int64
	db.Model(&storage.RefreshTokenRow{}).Where("client_id = ? AND revoked = 1", tag).Count(&n)
	return n
}

// TestRevokeFamily_ScopedToFamily 连坐只能波及本家族。
//
// family_id 写错或 WHERE 漏条件, 后果是把无关用户一起踢下线。
func TestRevokeFamily_ScopedToFamily(t *testing.T) {
	db := storagetest.Open(t)
	repo := storage.NewGrantStore(db)

	_, _, tagA := seedFixture(t, db, repo)
	codeB, _, tagB := seedFixture(t, db, repo)

	n, err := repo.RevokeFamily(context.Background(), op.HashOpaque(codeB))
	if err != nil {
		t.Fatalf("撤销失败: %v", err)
	}
	if n != 2 {
		t.Errorf("撤销了 %d 条, 期望 2 条", n)
	}
	if got := countRevoked(t, db, tagA); got != 0 {
		t.Errorf("另一个家族被波及: 撤销了 %d 条 —— 会把无关用户一起踢下线", got)
	}
	if got := countRevoked(t, db, tagB); got != 2 {
		t.Errorf("本家族只撤销了 %d 条, 期望 2 条", got)
	}

	// 幂等: 再撤一次应当 0 行
	//
	// ⚠️ 这条断言【抓不住】"WHERE 漏了 revoked = 0"这种变异 —— MySQL 默认
	// 统计的是【实际改变的行数】而非匹配行数, 把 revoked=1 再写成 1 不算改变。
	// 也就是说那个条件对结果没有影响, 是个等价变异。留着它是为了让 SQL 表达
	// 意图 (只动还有效的) 并让索引更好用, 不是为了正确性。
	if again, _ := repo.RevokeFamily(context.Background(), op.HashOpaque(codeB)); again != 0 {
		t.Errorf("重复撤销返回 %d 行, 期望 0", again)
	}
}

// TestRevokeFamily_EmptyIDIsNoop 空 family_id 绝不能变成"撤销所有 family_id 为空的行"。
//
// # 为什么要专门插一条空 family_id 的脏数据
//
// 第一版只断言"不波及正常家族"—— 但正常家族的 family_id 都非空, 去掉短路
// 之后查询变成 WHERE family_id = ” 同样匹配不到它们, 测试照常通过。
// 变异测试当场暴露了这一点: 断言测的是【这个守卫不存在时也成立】的事。
//
// 守卫真正防的是"库里存在 family_id 为空的行"这种情形 (历史数据 / 手工插入 /
// 将来某条路径漏传)。要测它, 就必须让那种行真的存在。
//
// 在本测试独占的临时库里跑: 守卫一旦失效, 这条语句会改掉整张表里 family_id 为空的行。
func TestRevokeFamily_EmptyIDIsNoop(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	repo := storage.NewGrantStore(db)
	_, _, tag := seedFixture(t, db, repo)

	// 脏数据: family_id 为空的 refresh
	orphanTag := tag + "-orphan"
	if err := optest.SeedRefresh(context.Background(), repo, &op.RefreshToken{
		TokenHash: op.HashOpaque(orphanTag), FamilyID: "", UserID: "1",
		ClientID: orphanTag, Scope: "openid", ExpiresAt: time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("插入空 family_id 的行失败: %v", err)
	}
	t.Cleanup(func() { db.Where("client_id = ?", orphanTag).Delete(&storage.RefreshTokenRow{}) })

	if n, err := repo.RevokeFamily(context.Background(), ""); err != nil || n != 0 {
		t.Errorf("空 family_id 撤销了 %d 条 (err=%v), 期望 0 且无副作用\n"+
			"  少了短路守卫, 它会变成「撤销所有 family_id 为空的行」", n, err)
	}
	if got := countRevoked(t, db, orphanTag); got != 0 {
		t.Error("空 family_id 的行被撤销了 —— 守卫失效")
	}
	if got := countRevoked(t, db, tag); got != 0 {
		t.Errorf("空 family_id 波及了正常家族: %d 条", got)
	}
}

// TestRepository_旧版本写的行没有资源 旧版本程序不写 resource 列 (库里是 NULL);
// 新版本读出来是空串, 当作普通登录, 不报错。回退镜像再升回来时就会遇到这种行。
func TestRepository_旧版本写的行没有资源(t *testing.T) {
	db := storagetest.Open(t)
	repo := storage.NewGrantStore(db)
	tag := optest.UniqueTag("repo-null")
	t.Cleanup(func() { deleteTaggedGrantRows(t, db, tag) })
	ctx := context.Background()

	code := tag + "-code"
	if err := db.Exec("INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, pkce_challenge, expires_at) VALUES (?, ?, 7, 'https://app.example.test/cb', 'c', ?)",
		op.HashOpaque(code), tag, time.Now().Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	ac, err := optest.NewStore(repo).ConsumeCode(ctx, code, optest.AcceptCode)
	if err != nil || ac.Resource != "" {
		t.Fatalf("NULL 资源的授权码: %v, 资源 = %q", err, optest.ResourceOf(ac))
	}
	token := tag + "-refresh"
	if err := db.Exec("INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, expires_at, family_started_at) VALUES (?, 'f', 7, ?, ?, ?)",
		op.HashOpaque(token), tag, time.Now().Add(time.Hour), time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	rt, err := optest.NewStore(repo).ConsumeRefresh(ctx, token, optest.AcceptRefresh)
	if err != nil || rt.Resource != "" {
		t.Fatalf("NULL 资源的 refresh: %v, %+v", err, rt)
	}
	// 对照: 这两行确实是 NULL (不是空串) —— 测的是读 NULL 的路径
	var nulls int64
	if err := db.Raw("SELECT COUNT(*) FROM auth_codes WHERE client_id = ? AND resource IS NULL", tag).Scan(&nulls).Error; err != nil || nulls != 1 {
		t.Errorf("装置不对: resource 为 NULL 的授权码 %d 行 (%v)", nulls, err)
	}
}

// TestRepository_撤销同意也作废旧版本写的行 旧版本写的登录 refresh 资源是 NULL;
// 按「资源为空」撤销时它也要算进去。
func TestRepository_撤销同意也作废旧版本写的行(t *testing.T) {
	db := storagetest.Open(t)
	repo := storage.NewGrantStore(db)
	tag := optest.UniqueTag("repo-expire")
	t.Cleanup(func() { deleteTaggedGrantRows(t, db, tag) })
	ctx := context.Background()

	token := tag + "-refresh"
	if err := db.Exec("INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, expires_at, family_started_at) VALUES (?, 'f', 7, ?, ?, ?)",
		op.HashOpaque(token), tag, time.Now().Add(time.Hour), time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	// 对照: 按某个资源撤销, 不动它
	if n, err := repo.ExpireGrant(ctx, "7", tag, "https://api.example.test/mcp", time.Now()); err != nil || n != 0 {
		t.Fatalf("按资源撤销动了 NULL 行: %d (%v)", n, err)
	}
	if n, err := repo.ExpireGrant(ctx, "7", tag, "", time.Now()); err != nil || n != 1 {
		t.Fatalf("按空资源撤销: %d 条 (%v), 期望 1", n, err)
	}
	if _, err := optest.NewStore(repo).ConsumeRefresh(ctx, token, optest.AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
		t.Errorf("作废后再用: %v", err)
	}
}

// TestRepository_撤销后的行由清理任务删掉 撤销 (让它立即过期) 的行照常在这条链的保留期后被清理。
// 清理按时间删整张表, 所以在本测试独占的临时库里跑。
func TestRepository_撤销后的行由清理任务删掉(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	repo := storage.NewGrantStore(db)
	tag := optest.UniqueTag("repo-purge")
	t.Cleanup(func() { deleteTaggedGrantRows(t, db, tag) })
	ctx := context.Background()
	started := time.Now()
	for _, name := range []string{"revoked", "kept"} {
		if err := optest.SeedRefresh(ctx, repo, &op.RefreshToken{
			TokenHash: op.HashOpaque(tag + name), FamilyID: tag + name, UserID: "7", ClientID: tag,
			ExpiresAt: time.Now().Add(30 * 24 * time.Hour), FamilyStartedAt: &started, Resource: map[string]string{"revoked": "https://api.example.test/mcp", "kept": ""}[name],
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := repo.ExpireGrant(ctx, "7", tag, "https://api.example.test/mcp", time.Now()); err != nil || n != 1 {
		t.Fatalf("撤销: %d (%v)", n, err)
	}
	// 撤销掉的那一条链在保留期结束之后, 没撤销的那一条的起点晚一小时
	if err := db.Model(&storage.RefreshTokenRow{}).Where("family_id = ?", tag+"kept").Update("family_started_at", started.Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.PurgeExpired(ctx, op.PurgeCutoffs{RefreshFamiliesStarted: started.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var left []string
	db.Model(&storage.RefreshTokenRow{}).Where("client_id = ?", tag).Pluck("family_id", &left)
	if len(left) != 1 || left[0] != tag+"kept" {
		t.Errorf("清理后剩下 %v, 期望只剩没撤销的那条", left)
	}
}
