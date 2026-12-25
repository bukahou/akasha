package storage_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// 表结构迁移的测试都在临时库里跑 (storagetest.OpenScratchDatabase):
// 它们要建表、改表, 不能碰共用的库。

// latestTables 迁移到最新之后的全部表 (不含 goose 的版本表)。
var latestTables = []string{
	"users", "federated_identities", "auth_codes",
	"refresh_tokens", "pairwise_subs", "signing_keys", "consents",
}

// dropClientsVersion 删掉停用的 clients 表的那个迁移。
const dropClientsVersion = 12

func requiredVersion(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	v, err := storage.RequiredSchemaVersion(db)
	if err != nil {
		t.Fatalf("读取程序需要的版本失败: %v", err)
	}
	return v
}

func tableExists(t *testing.T, db *gorm.DB, table string) bool {
	t.Helper()
	var n int64
	if err := db.Raw("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?", table).
		Scan(&n).Error; err != nil {
		t.Fatalf("查询表 %s 是否存在失败: %v", table, err)
	}
	return n > 0
}

// TestMigrate_空库从零建到最新 空库 → up 建出全部表并登记到最新版本; 再 up 什么都不做。
func TestMigrate_空库从零建到最新(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	ctx := t.Context()
	required := requiredVersion(t, db)

	// 只读的三个查询: 都不得建出版本表
	if v, err := storage.SchemaVersion(ctx, db); err != nil || v != 0 {
		t.Fatalf("空库的版本 = (%d, %v), 期望 (0, nil)", v, err)
	}
	statuses, err := storage.MigrationStatuses(ctx, db)
	if err != nil {
		t.Fatalf("查询迁移状态失败: %v", err)
	}
	for _, s := range statuses {
		if s.Applied {
			t.Errorf("空库上 %s 显示为已执行", s.Name)
		}
	}
	if err := storage.CheckSchemaVersion(ctx, db); !errors.Is(err, storage.ErrSchemaBehind) {
		t.Errorf("空库的版本核对返回 %v, 期望 ErrSchemaBehind —— 没建表的库不能放服务起来", err)
	}
	if tableExists(t, db, "goose_db_version") {
		t.Fatal("只读查询建出了版本表 —— 查状态不能顺手改库")
	}

	applied, err := storage.MigrateUp(ctx, db)
	if err != nil {
		t.Fatalf("up 失败: %v", err)
	}
	if len(applied) != len(statuses) {
		t.Errorf("up 执行了 %d 个迁移, 期望全部 %d 个", len(applied), len(statuses))
	}
	for _, table := range latestTables {
		if !tableExists(t, db, table) {
			t.Errorf("up 之后缺表 %s", table)
		}
	}
	if tableExists(t, db, "clients") {
		t.Error("up 之后停用的 clients 表还在")
	}
	if v, err := storage.SchemaVersion(ctx, db); err != nil || v != required {
		t.Errorf("up 之后的版本 = (%d, %v), 期望 (%d, nil)", v, err, required)
	}
	if err := storage.CheckSchemaVersion(ctx, db); err != nil {
		t.Errorf("up 之后的版本核对仍不通过: %v", err)
	}

	// 可重复执行: 第二次什么都不做, 不报错
	again, err := storage.MigrateUp(ctx, db)
	if err != nil || len(again) != 0 {
		t.Errorf("第二次 up = (%d 个, %v), 期望 (0 个, nil)", len(again), err)
	}
	statuses, err = storage.MigrationStatuses(ctx, db)
	if err != nil {
		t.Fatalf("查询迁移状态失败: %v", err)
	}
	for _, s := range statuses {
		if !s.Applied {
			t.Errorf("up 之后 %s 仍显示为待执行", s.Name)
		}
	}
}

// TestMigrate_排序规则不区分大小写的空库 拒绝建表, 说明里写着怎么改; 照着改完就能建。
func TestMigrate_排序规则不区分大小写的空库(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	ctx := t.Context()
	var name string
	if err := db.Raw("SELECT DATABASE()").Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	collate := func(collation string) {
		if err := db.Exec("ALTER DATABASE `" + name + "` COLLATE " + collation).Error; err != nil {
			t.Fatal(err)
		}
	}
	collate("utf8mb4_general_ci")
	if applied, err := storage.MigrateUp(ctx, db); !errors.Is(err, storage.ErrCollation) || len(applied) != 0 || tableExists(t, db, "users") {
		t.Fatalf("执行了 %d 个 (%v), 期望 ErrCollation 且一张表都没建", len(applied), err)
	}
	collate("utf8mb4_bin")
	if applied, err := storage.MigrateUp(ctx, db); err != nil || len(applied) == 0 {
		t.Errorf("改对之后: 执行了 %d 个 (%v)", len(applied), err)
	}
}

func TestCaseSensitive(t *testing.T) {
	for collation, want := range map[string]bool{
		"utf8mb4_bin": true, "utf8mb4_0900_bin": true, "utf8mb4_0900_as_cs": true, "utf8mb4_ja_0900_as_cs_ks": true, "latin1_general_cs": true,
		"utf8mb4_0900_ai_ci": false, "utf8mb4_general_ci": false, "utf8mb4_cs_0900_ai_ci": false, "utf8mb4_ja_0900_as_cs": true, "": false,
	} {
		if got := storage.CaseSensitive(collation); got != want {
			t.Errorf("%q: %v, 期望 %v", collation, got, want)
		}
	}
}

// TestMigrate_已有表的库只登记基线 引入迁移之前就在用的库: 表都在, 没有版本表。
// up 对基线只登记版本, 不动已有的表和数据; 之后的迁移照常执行。
func TestMigrate_已有表的库只登记基线(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	ctx := t.Context()
	if err := storage.CreateTablesWithoutVersioning(ctx, db, 1); err != nil {
		t.Fatalf("准备已有表的库失败: %v", err)
	}
	if tableExists(t, db, "goose_db_version") {
		t.Fatal("准备步骤建出了版本表, 装置不对")
	}
	const internalID = "0000000000000000000000000000000000000000000000000000000000000001"
	if err := db.Exec("INSERT INTO users (internal_id, username) VALUES (?, ?)", internalID, "scratch-user").Error; err != nil {
		t.Fatalf("写入已有数据失败: %v", err)
	}

	// 对照: 这样的库在登记版本之前不能放服务起来
	if err := storage.CheckSchemaVersion(ctx, db); !errors.Is(err, storage.ErrSchemaBehind) {
		t.Errorf("未登记版本的库的版本核对返回 %v, 期望 ErrSchemaBehind", err)
	}

	applied, err := storage.MigrateUp(ctx, db)
	if err != nil {
		t.Fatalf("up 失败: %v", err)
	}
	if len(applied) == 0 || applied[0].Version != 1 {
		t.Fatalf("up 执行了 %+v, 期望从基线 (版本 1) 开始", applied)
	}
	var n int64
	if err := db.Raw("SELECT COUNT(*) FROM users WHERE internal_id = ?", internalID).Scan(&n).Error; err != nil || n != 1 {
		t.Errorf("已有数据在 up 之后剩 (%d 行, %v), 期望 1 行", n, err)
	}
	if err := storage.CheckSchemaVersion(ctx, db); err != nil {
		t.Errorf("up 之后的版本核对仍不通过: %v", err)
	}
}

// TestMigrate_删掉停用的clients表 迁移到上一版的库 (有 clients 表, 里面可能还有旧行) 执行 up:
// 从删表这一个迁移做起, 别的表与数据不动。表已经被手动删掉的库上同样能执行。
func TestMigrate_删掉停用的clients表(t *testing.T) {
	for _, alreadyDropped := range []bool{false, true} {
		db := storagetest.OpenScratchDatabase(t)
		ctx := t.Context()
		if err := storage.MigrateUpTo(ctx, db, dropClientsVersion-1); err != nil {
			t.Fatalf("迁移到上一版失败: %v", err)
		}
		if !tableExists(t, db, "clients") {
			t.Fatal("装置不对: 上一版的库应当有 clients 表")
		}
		const internalID = "0000000000000000000000000000000000000000000000000000000000000002"
		if err := db.Exec("INSERT INTO users (internal_id, username) VALUES (?, ?)", internalID, "scratch-keep").Error; err != nil {
			t.Fatal(err)
		}
		if alreadyDropped {
			if err := db.Exec("DROP TABLE clients").Error; err != nil {
				t.Fatal(err)
			}
		} else if err := db.Exec(`INSERT INTO clients (client_id, name, redirect_uris, post_logout_redirect_uris)
			VALUES ('old-client', 'old', '[]', '[]')`).Error; err != nil {
			t.Fatal(err)
		}

		applied, err := storage.MigrateUp(ctx, db)
		if err != nil {
			t.Fatalf("表已手动删过=%v: up 失败: %v", alreadyDropped, err)
		}
		if want := int(requiredVersion(t, db) - dropClientsVersion + 1); len(applied) != want || applied[0].Version != dropClientsVersion {
			t.Errorf("up 执行了 %+v, 期望从版本 %d 起的 %d 个", applied, dropClientsVersion, want)
		}
		if tableExists(t, db, "clients") {
			t.Error("up 之后 clients 表还在")
		}
		var n int64
		if err := db.Raw("SELECT COUNT(*) FROM users WHERE internal_id = ?", internalID).Scan(&n).Error; err != nil || n != 1 {
			t.Errorf("别的表的数据在 up 之后剩 (%d 行, %v), 期望 1 行", n, err)
		}
		if err := storage.CheckSchemaVersion(ctx, db); err != nil {
			t.Errorf("up 之后的版本核对不通过: %v", err)
		}
	}
}

// beforeRefreshReuse 加「续期换掉的时刻」与清理用的索引 (迁移 13–15) 之前的版本。
const beforeRefreshReuse = 12

// undoRefreshReuse 把库的结构退回 beforeRefreshReuse 的语句 (要退回时由人执行)。平常不需要: 换回旧镜像即可,
// 旧代码不读新列, 索引只影响快慢 —— 见 TestMigrate_旧版本写的行照常能用。
var undoRefreshReuse = []string{
	"ALTER TABLE auth_codes DROP INDEX idx_expires",
	"ALTER TABLE refresh_tokens DROP INDEX idx_family_started",
	"ALTER TABLE refresh_tokens DROP COLUMN replaced_at",
	"DELETE FROM goose_db_version WHERE version_id > 12",
}

// TestMigrate_旧版本写的行照常能用 库在上一版时写进去的授权码与 refresh (没有 replaced_at), 迁移之后新代码照常兑换、续期、
// 判重放; 迁移之后旧代码写的行 (不写这一列) 同样。
func TestMigrate_旧版本写的行照常能用(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	ctx := t.Context()
	if err := storage.MigrateUpTo(ctx, db, beforeRefreshReuse); err != nil {
		t.Fatal(err)
	}
	// 旧代码的 INSERT (列清单里没有 replaced_at)
	writeOld := func(name string) {
		t.Helper()
		later := time.Now().Add(time.Hour)
		if err := db.Exec("INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, pkce_challenge, expires_at, consumed, auth_time, resource) VALUES (?, 'c', 1, 'https://app.example.test/cb', 'openid offline_access', '', 'x', ?, 0, NULL, '')",
			op.HashOpaque("code-"+name), later).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, scope, expires_at, revoked, auth_time, family_started_at, resource) VALUES (?, ?, 1, 'c', 'openid offline_access', ?, 0, NULL, ?, '')",
			op.HashOpaque("refresh-"+name), "family-"+name, later, time.Now()).Error; err != nil {
			t.Fatal(err)
		}
	}
	writeOld("before")
	applied, err := storage.MigrateUp(ctx, db)
	if err != nil || len(applied) != int(requiredVersion(t, db)-beforeRefreshReuse) {
		t.Fatalf("up 执行了 %+v (%v)", applied, err)
	}
	writeOld("after")

	s := optest.NewStore(storage.NewGrantStore(db))
	for _, name := range []string{"before", "after"} {
		if _, err := s.ConsumeCode(ctx, "code-"+name, optest.AcceptCode); err != nil {
			t.Errorf("%s: 兑换: %v", name, err)
		}
		if _, err := s.ConsumeRefresh(ctx, "refresh-"+name, optest.AcceptRefresh); err != nil {
			t.Errorf("%s: 续期: %v", name, err)
		}
		if _, err := s.ConsumeRefresh(ctx, "refresh-"+name, optest.AcceptRefresh); !errors.Is(err, op.ErrRefreshReplayed) {
			t.Errorf("%s: 用过的再来: %v, 期望重放", name, err)
		}
	}
}

// TestMigrate_退回上一版的语句 undoRefreshReuse 执行之后, 结构与只迁移到上一版时逐列、逐索引相同; 再 up 又回到最新。
func TestMigrate_退回上一版的语句(t *testing.T) {
	ctx := t.Context()
	previous := storagetest.OpenScratchDatabase(t)
	if err := storage.MigrateUpTo(ctx, previous, beforeRefreshReuse); err != nil {
		t.Fatal(err)
	}
	db := storagetest.OpenMigratedScratchDatabase(t)
	latest := describeSchema(t, db)
	for _, stmt := range undoRefreshReuse {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if got, want := strings.Join(describeSchema(t, db), "\n"), strings.Join(describeSchema(t, previous), "\n"); got != want {
		t.Errorf("退回之后的结构与上一版不同\n--- 得到\n%s\n--- 期望\n%s", got, want)
	}
	if v, err := storage.SchemaVersion(ctx, db); err != nil || v != beforeRefreshReuse {
		t.Errorf("退回之后的版本 = (%d, %v), 期望 %d", v, err, beforeRefreshReuse)
	}
	if _, err := storage.MigrateUp(ctx, db); err != nil {
		t.Fatalf("退回之后再 up: %v", err)
	}
	if got := strings.Join(describeSchema(t, db), "\n"); got != strings.Join(latest, "\n") {
		t.Errorf("退回再 up 之后的结构与直接迁移到最新的不同:\n%s", got)
	}
}

// TestCheckSchemaVersion 库比程序旧 → 拒绝启动; 库比程序新 → 放行 (回退镜像时就是这样)。
func TestCheckSchemaVersion(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	ctx := t.Context()
	required := requiredVersion(t, db)
	if _, err := storage.MigrateUp(ctx, db); err != nil {
		t.Fatalf("up 失败: %v", err)
	}

	newer := "INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, 1)"
	if err := db.Exec(newer, required+1).Error; err != nil {
		t.Fatalf("登记更新的版本失败: %v", err)
	}
	if err := storage.CheckSchemaVersion(ctx, db); err != nil {
		t.Errorf("库比程序新时被拒: %v —— 回退到旧镜像会起不来", err)
	}

	if err := db.Exec("DELETE FROM goose_db_version WHERE version_id >= ?", required).Error; err != nil {
		t.Fatalf("删除版本记录失败: %v", err)
	}
	err := storage.CheckSchemaVersion(ctx, db)
	if !errors.Is(err, storage.ErrSchemaBehind) {
		t.Fatalf("库比程序旧时返回 %v, 期望 ErrSchemaBehind", err)
	}
	if !strings.Contains(err.Error(), "akasha migrate up") {
		t.Errorf("拒绝启动的说明没有指出要执行的命令: %v", err)
	}
}

// TestSchemaSQL与迁移结果一致 scripts/schema.sql 是"全部迁移执行后的结构"的抄本,
// 给人读、给手动建库用。两边逐列、逐索引比对, 改了迁移忘了改它 (或反过来) 这里会红。
func TestSchemaSQL与迁移结果一致(t *testing.T) {
	ctx := t.Context()
	migrated := storagetest.OpenScratchDatabase(t)
	if _, err := storage.MigrateUp(ctx, migrated); err != nil {
		t.Fatalf("up 失败: %v", err)
	}

	fromScript := storagetest.OpenScratchDatabase(t)
	raw, err := os.ReadFile("../../scripts/schema.sql")
	if err != nil {
		t.Fatalf("读取 schema.sql 失败: %v", err)
	}
	for _, stmt := range schemaStatements(string(raw)) {
		if err := fromScript.Exec(stmt).Error; err != nil {
			t.Fatalf("执行 schema.sql 失败: %v\n%s", err, stmt)
		}
	}

	want, got := describeSchema(t, migrated), describeSchema(t, fromScript)
	if len(want) == 0 {
		t.Fatal("迁移之后读不到任何表结构, 比对装置不对")
	}
	if strings.Join(want, "\n") != strings.Join(got, "\n") {
		t.Errorf("schema.sql 与迁移结果不一致\n--- 迁移结果\n%s\n--- schema.sql\n%s",
			strings.Join(want, "\n"), strings.Join(got, "\n"))
	}
}

// schemaStatements 把 schema.sql 拆成语句: 去掉整行注释, 按行尾分号切开;
// 跳过建库与 USE (临时库已经选好了)。
func schemaStatements(script string) []string {
	var stmts []string
	var cur strings.Builder
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		cur.WriteString(line)
		cur.WriteString("\n")
		if strings.HasSuffix(trimmed, ";") {
			stmt := strings.TrimSpace(cur.String())
			cur.Reset()
			upper := strings.ToUpper(stmt)
			if strings.HasPrefix(upper, "CREATE DATABASE") || strings.HasPrefix(upper, "USE ") {
				continue
			}
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}

// describeSchema 当前库里除版本表以外的表结构: 表注释、每一列、每个索引, 一行一项。
func describeSchema(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	queries := []string{
		`SELECT CONCAT_WS(' | ', 'table', table_name, table_comment)
		   FROM information_schema.tables
		  WHERE table_schema = DATABASE() AND table_name <> 'goose_db_version'
		  ORDER BY table_name`,
		`SELECT CONCAT_WS(' | ', 'column', table_name, ordinal_position, column_name, column_type,
		                  is_nullable, IFNULL(column_default, '<NULL>'), extra, column_comment)
		   FROM information_schema.columns
		  WHERE table_schema = DATABASE() AND table_name <> 'goose_db_version'
		  ORDER BY table_name, ordinal_position`,
		`SELECT CONCAT_WS(' | ', 'index', table_name, index_name, non_unique, seq_in_index, column_name)
		   FROM information_schema.statistics
		  WHERE table_schema = DATABASE() AND table_name <> 'goose_db_version'
		  ORDER BY table_name, index_name, seq_in_index`,
	}
	var out []string
	for _, q := range queries {
		var rows []string
		if err := db.Raw(q).Scan(&rows).Error; err != nil {
			t.Fatalf("读取表结构失败: %v", err)
		}
		out = append(out, rows...)
	}
	return out
}

// TestClientIDColumnsFitMaxLength 写 client_id 的各表, 列宽与程序认的上限 (client.MaxClientIDLength)
// 相同: 程序放进来的 client_id 都写得进库, 写不进库的在查登记时就被拒了。
func TestClientIDColumnsFitMaxLength(t *testing.T) {
	db := storagetest.OpenScratchDatabase(t)
	if _, err := storage.MigrateUp(t.Context(), db); err != nil {
		t.Fatalf("up 失败: %v", err)
	}
	tables := []string{"auth_codes", "refresh_tokens", "pairwise_subs", "consents"}
	for _, table := range tables {
		var width int64
		if err := db.Raw(`SELECT character_maximum_length FROM information_schema.columns
			WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'client_id'`, table).
			Scan(&width).Error; err != nil {
			t.Fatalf("读取 %s.client_id 的列宽失败: %v", table, err)
		}
		if width != client.MaxClientIDLength {
			t.Errorf("%s.client_id 列宽 %d, 程序的上限 %d —— 两边必须一致", table, width, client.MaxClientIDLength)
		}
	}
	var redirectWidth int64
	if err := db.Raw(`SELECT character_maximum_length FROM information_schema.columns
		WHERE table_schema = DATABASE() AND table_name = 'auth_codes' AND column_name = 'redirect_uri'`).
		Scan(&redirectWidth).Error; err != nil {
		t.Fatalf("读取 auth_codes.redirect_uri 的列宽失败: %v", err)
	}
	if redirectWidth != client.MaxRedirectURILength {
		t.Errorf("auth_codes.redirect_uri 列宽 %d, 程序的上限 %d —— 两边必须一致", redirectWidth, client.MaxRedirectURILength)
	}
	// 阳性对照: 写一行正好上限长度的 client_id, 读回来一字不差
	long := strings.Repeat("c", client.MaxClientIDLength)
	if err := db.Exec(`INSERT INTO consents (user_id, client_id) VALUES (1, ?)`, long).Error; err != nil {
		t.Fatalf("写入上限长度的 client_id 失败: %v", err)
	}
	var got string
	if err := db.Raw(`SELECT client_id FROM consents WHERE user_id = 1`).Scan(&got).Error; err != nil || got != long {
		t.Errorf("读回的 client_id 长度 %d (err=%v), 期望 %d", len(got), err, len(long))
	}
}
