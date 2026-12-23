package storage_test

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// 删除账号要对整张表下结论 (删干净、别人的不动), 所以在独占的临时库里跑
// (storagetest.OpenMigratedScratchDatabase: 建库 + 迁移到最新, 测完删库)。

// TestUserDataTables_与库结构一致 ⭐ 删账号的清单 = 迁移到最新的库里所有带 user_id 列的表。
// 哪张表新加了 user_id 而清单没跟上, 这里红 —— 否则删账号会漏掉那张表, 且没有任何症状。
func TestUserDataTables_与库结构一致(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	var tables []string
	if err := db.Raw(`SELECT table_name FROM information_schema.columns
		WHERE table_schema = DATABASE() AND column_name = 'user_id' ORDER BY table_name`).Scan(&tables).Error; err != nil {
		t.Fatal(err)
	}
	// 阳性对照: 查询确实看得见表 (查询写坏时会是空列表, 而不是"一致")
	if !slices.Contains(tables, "federated_identities") {
		t.Fatalf("information_schema 里没查到 federated_identities: %v", tables)
	}
	want := slices.Clone(storage.UserDataTables)
	sort.Strings(want)
	if !slices.Equal(tables, want) {
		t.Errorf("带 user_id 的表 = %v\n  删账号的清单 = %v", tables, want)
	}
}

// seedUser 在临时库里建一个账号, 并在 storage.UserDataTables 的每张表里给它写一行。
// 返回表内主键。每张表都必须有写法, 清单里新加了表而这里没跟上会直接失败。
func seedUser(t *testing.T, db *gorm.DB, tag string) int64 {
	t.Helper()
	svc := account.NewService(storage.NewAccountStore(db))
	u, err := svc.ResolveUpstreamIdentity(t.Context(), account.UpstreamIdentity{
		Provider: "testprovider", Subject: "erase-" + tag,
		Email: "shared@example.test", Name: "Erase " + tag,
	})
	if err != nil {
		t.Fatalf("建号失败: %v", err)
	}
	hash := func(kind string) string { // 64 位, 本账号与用途独有
		return fmt.Sprintf("%-64s", kind+"-"+tag)[:64]
	}
	exp := time.Now().Add(time.Hour).UTC()
	seed := map[string]func() error{
		"federated_identities": func() error { return nil }, // 建号时已写
		"pairwise_subs": func() error {
			return db.Exec("INSERT INTO pairwise_subs (client_id, sub, user_id) VALUES (?, ?, ?)",
				"client-"+tag, hash("sub"), u.ID).Error
		},
		"auth_codes": func() error {
			return db.Exec(`INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, pkce_challenge, expires_at)
				VALUES (?, ?, ?, ?, ?, ?)`, hash("code"), "client-"+tag, u.ID, "https://app.example.test/cb", "c", exp).Error
		},
		"refresh_tokens": func() error {
			return db.Exec(`INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, expires_at)
				VALUES (?, ?, ?, ?, ?)`, hash("refresh"), hash("family"), u.ID, "client-"+tag, exp).Error
		},
		"consents": func() error {
			return db.Exec("INSERT INTO consents (user_id, client_id, scope) VALUES (?, ?, ?)", u.ID, "client-"+tag, "openid").Error
		},
	}
	for _, table := range storage.UserDataTables {
		insert, ok := seed[table]
		if !ok {
			t.Fatalf("测试没有给 %s 写一行的写法: 清单加了表, 这里也要跟上", table)
		}
		if err := insert(); err != nil {
			t.Fatalf("写 %s 失败: %v", table, err)
		}
	}
	return int64ID(t, u.ID)
}

// int64ID 库的用户编号 → 表内主键 (本服务给出的编号是表内主键的十进制写法)。
func int64ID(t *testing.T, id account.UserID) int64 {
	t.Helper()
	n, err := strconv.ParseInt(string(id), 10, 64)
	if err != nil {
		t.Fatalf("用户编号 %q 不是十进制整数: %v", id, err)
	}
	return n
}

// rowsOf 一个账号在 users 与各表里的行数。
func rowsOf(t *testing.T, db *gorm.DB, userID int64) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	var n int64
	db.Table(storage.UsersTable).Where("id = ?", userID).Count(&n)
	out[storage.UsersTable] = n
	for _, table := range storage.UserDataTables {
		var m int64
		if err := db.Table(table).Where("user_id = ?", userID).Count(&m).Error; err != nil {
			t.Fatal(err)
		}
		out[table] = m
	}
	return out
}

// TestDeleteUser_删干净且不动别人 ⭐ 一个事务里删掉这个账号在每张表里的行; 另一个账号的行一行不少。
func TestDeleteUser_删干净且不动别人(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	admin := storage.NewAccountAdmin(db)
	victim, other := seedUser(t, db, "a"), seedUser(t, db, "b")
	otherBefore := rowsOf(t, db, other)

	preview, err := admin.CountUserData(t.Context(), victim)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview) != 1+len(storage.UserDataTables) || preview[0].Table != storage.UsersTable {
		t.Fatalf("预览 = %+v", preview)
	}
	for _, r := range preview {
		if r.Rows != 1 {
			t.Errorf("预览: %s 有 %d 行, 期望 1", r.Table, r.Rows)
		}
	}
	if got := rowsOf(t, db, victim); got[storage.UsersTable] != 1 {
		t.Fatal("预览就把账号删了")
	}

	deleted, err := admin.DeleteUser(t.Context(), victim)
	if err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	for _, r := range deleted {
		if r.Rows != 1 {
			t.Errorf("删除: %s 删了 %d 行, 期望 1", r.Table, r.Rows)
		}
	}
	for table, n := range rowsOf(t, db, victim) {
		if n != 0 {
			t.Errorf("删除后 %s 里还有这个账号的 %d 行", table, n)
		}
	}
	if got := rowsOf(t, db, other); !mapsEqual(got, otherBefore) {
		t.Errorf("别的账号的行被动了: 前 %v, 后 %v", otherBefore, got)
	}

	// 再删一次: 不存在
	if _, err := admin.DeleteUser(t.Context(), victim); !errors.Is(err, storage.ErrUserNotFound) {
		t.Errorf("删不存在的账号: %v, 期望 ErrUserNotFound", err)
	}
	if _, err := admin.CountUserData(t.Context(), victim); !errors.Is(err, storage.ErrUserNotFound) {
		t.Errorf("预览不存在的账号: %v, 期望 ErrUserNotFound", err)
	}
}

// TestDeleteUser_同一上游再登录 删除之后同一个上游账号再登录: 重新建号, internal_id 与删除前相同
// (于是各应用里的 sub 也相同); 新账号没有任何旧数据。
func TestDeleteUser_同一上游再登录(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	userID := seedUser(t, db, "again")
	before, _ := storage.NewAccountStore(db).GetUserByID(t.Context(), account.UserID(strconv.FormatInt(userID, 10)))
	if _, err := storage.NewAccountAdmin(db).DeleteUser(t.Context(), userID); err != nil {
		t.Fatal(err)
	}
	again, err := account.NewService(storage.NewAccountStore(db)).ResolveUpstreamIdentity(t.Context(), account.UpstreamIdentity{
		Provider: "testprovider", Subject: "erase-again", Email: "shared@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if int64ID(t, again.ID) == userID || again.InternalID != before.InternalID {
		t.Errorf("再登录: id %d → %s, internal_id 相同 = %v (期望新 id、同一个 internal_id)",
			userID, again.ID, again.InternalID == before.InternalID)
	}
	rows := rowsOf(t, db, int64ID(t, again.ID))
	for _, table := range storage.UserDataTables[1:] {
		if rows[table] != 0 {
			t.Errorf("新账号在 %s 里有 %d 行旧数据", table, rows[table])
		}
	}
}

// TestFindByEmail 只读: 邮箱相同的账号都列出来 (含上游), 别的不列。
func TestFindByEmail(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	a, b := seedUser(t, db, "fa"), seedUser(t, db, "fb")
	if _, err := account.NewService(storage.NewAccountStore(db)).ResolveUpstreamIdentity(t.Context(), account.UpstreamIdentity{
		Provider: "testprovider", Subject: "erase-other-mail", Email: "other@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := storage.NewAccountAdmin(db).FindByEmail(t.Context(), "shared@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != a || got[1].ID != b {
		t.Fatalf("FindByEmail = %+v, 期望 %d 与 %d", got, a, b)
	}
	if !slices.Equal(got[0].Providers, []string{"testprovider"}) || got[0].Status != storage.StatusActive {
		t.Errorf("列出的内容 = %+v", got[0])
	}
	// 本人来信写的大小写与上游给的不同, 也要找得到
	if other, err := storage.NewAccountAdmin(db).FindByEmail(t.Context(), "Shared@Example.TEST"); err != nil || len(other) != 2 {
		t.Errorf("大小写不同: %+v, %v", other, err)
	}
	if none, err := storage.NewAccountAdmin(db).FindByEmail(t.Context(), "nobody@example.test"); err != nil || len(none) != 0 {
		t.Errorf("没有的邮箱: %+v, %v", none, err)
	}
	// 只读: 什么都没删
	if rowsOf(t, db, a)[storage.UsersTable] != 1 {
		t.Error("FindByEmail 改了库")
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
