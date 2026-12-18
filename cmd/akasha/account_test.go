package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// TestRunAccount_用法 参数不对一律退出码 2, 不连库。
// --confirm 写在编号之后不被接受: 宁可报错, 也不让人以为删了而其实只是预览。
func TestRunAccount_用法(t *testing.T) {
	for _, args := range [][]string{
		nil, {"remove"}, {"delete"}, {"delete", "abc"}, {"delete", "0"}, {"delete", "-3"},
		{"delete", "5", "--confirm"}, {"delete", "5", "6"}, {"find"}, {"find", "--email", " "}, {"find", "x@example.test"},
	} {
		var out, errOut bytes.Buffer
		if code := runAccount(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("参数 %q: 退出码 %d, 期望 2 并打印用法", args, code)
		}
	}
	t.Setenv("AKASHA_DB_DSN", "")
	var out, errOut bytes.Buffer
	if code := runAccount([]string{"delete", "5"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "AKASHA_DB_DSN") {
		t.Errorf("连接串为空: 退出码 %d, 输出 %q", code, errOut.String())
	}
}

// TestRunAccount_查找预览删除 ⭐ 在临时库里: 按邮箱找到编号 → 不带 --confirm 只预览 (不删) →
// --confirm 删干净并留一条结构化日志 (不带任何用户标识) → 再删报不存在。
func TestRunAccount_查找预览删除(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	t.Setenv("AKASHA_DB_DSN", scratchDSN(t, db))
	t.Setenv("AKASHA_DB_LOG_LEVEL", "silent")

	svc := account.NewService(storage.NewAccountStore(db))
	u, err := svc.ResolveUpstreamIdentity(t.Context(), account.UpstreamIdentity{
		Provider: "testprovider", Subject: "cli-erase", Email: "cli@example.test", Name: "CLI",
	})
	if err != nil {
		t.Fatal(err)
	}
	keep, err := svc.ResolveUpstreamIdentity(t.Context(), account.UpstreamIdentity{
		Provider: "testprovider", Subject: "cli-keep", Email: "keep@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 编号是表内主键的十进制写法 (子命令收的就是它)
	uID, keepID := int64ID(t, u.ID), int64ID(t, keep.ID)
	exp := time.Now().Add(time.Hour).UTC()
	for _, uid := range []int64{uID, keepID} {
		if err := db.Exec(`INSERT INTO refresh_tokens (token_hash, family_id, user_id, client_id, expires_at)
			VALUES (?, ?, ?, ?, ?)`, fmt.Sprintf("cli-refresh-%052d", uid), fmt.Sprintf("cli-family-%053d", uid), uid, "cli-client", exp).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("INSERT INTO pairwise_subs (client_id, sub, user_id) VALUES (?, ?, ?)",
			"cli-client", fmt.Sprintf("cli-sub-%056d", uid), uid).Error; err != nil {
			t.Fatal(err)
		}
	}
	id := strconv.FormatInt(uID, 10)

	var out, errOut bytes.Buffer
	if code := runAccount([]string{"find", "--email", "cli@example.test"}, &out, &errOut); code != 0 {
		t.Fatalf("find: 退出码 %d, %s", code, errOut.String())
	}
	// 按行取第一列 (编号) 比对: 按子串找会误中建号时间里的数字
	if ids := firstColumns(out.String()); !slices.Equal(ids, []string{"编号", id}) {
		t.Errorf("find 列出的编号 = %v, 期望只有 %s (另一个账号 %d 不该出现):\n%s", ids, id, keepID, out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runAccount([]string{"delete", id}, &out, &errOut); code != 0 {
		t.Fatalf("预览: 退出码 %d, %s", code, errOut.String())
	}
	for _, want := range []string{"预览", "users", "refresh_tokens", "pairwise_subs", "--confirm"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("预览输出缺 %q:\n%s", want, out.String())
		}
	}
	if n := countRows(t, db, "users", "id", uID); n != 1 {
		t.Fatal("没带 --confirm 就删了")
	}

	out.Reset()
	errOut.Reset()
	if code := runAccount([]string{"delete", "--confirm", id}, &out, &errOut); code != 0 {
		t.Fatalf("删除: 退出码 %d, %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "已删除") {
		t.Errorf("删除输出:\n%s", out.String())
	}
	for _, table := range []string{"federated_identities", "refresh_tokens", "pairwise_subs"} {
		if n := countRows(t, db, table, "user_id", uID); n != 0 {
			t.Errorf("%s 里还有 %d 行", table, n)
		}
		if n := countRows(t, db, table, "user_id", keepID); n != 1 {
			t.Errorf("另一个账号在 %s 里的行被动了 (%d 行)", table, n)
		}
	}
	if n := countRows(t, db, "users", "id", uID); n != 0 {
		t.Error("users 那一行还在")
	}
	// 结构化日志: 一条 account.deleted, 只有各表行数
	var entry map[string]any
	if err := json.Unmarshal(errOut.Bytes(), &entry); err != nil {
		t.Fatalf("stderr 不是一条 JSON 日志: %q", errOut.String())
	}
	if entry["event"] != "account.deleted" || entry["refresh_tokens"] != float64(1) || entry["users"] != float64(1) {
		t.Errorf("日志 = %v", entry)
	}
	allowed := map[string]bool{"time": true, "level": true, "msg": true, "event": true, "users": true,
		"federated_identities": true, "pairwise_subs": true, "auth_codes": true, "refresh_tokens": true, "consents": true}
	for k := range entry {
		if !allowed[k] {
			t.Errorf("日志多了字段 %q (只该有各表行数)", k)
		}
	}
	for _, leak := range []string{"cli@example.test", "cli-refresh-", "cli-sub-", u.InternalID, u.Username} {
		if strings.Contains(errOut.String(), leak) {
			t.Errorf("日志里出现了不该有的 %q", leak)
		}
	}
	if strings.Contains(out.String(), "cli-refresh-") || strings.Contains(out.String(), "cli-sub-") || strings.Contains(out.String(), u.InternalID) {
		t.Error("输出里出现了令牌哈希或内部标识")
	}

	errOut.Reset()
	if code := runAccount([]string{"delete", "--confirm", id}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "不存在") {
		t.Errorf("再删一次: 退出码 %d, %q", code, errOut.String())
	}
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

// firstColumns 每个非空行的第一列。
func firstColumns(out string) []string {
	var cols []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			cols = append(cols, f[0])
		}
	}
	return cols
}

func countRows(t *testing.T, db *gorm.DB, table, column string, id int64) int64 {
	t.Helper()
	var n int64
	if err := db.Table(table).Where(column+" = ?", id).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}
