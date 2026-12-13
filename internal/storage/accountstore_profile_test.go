package storage_test

import (
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// 每次登录用上游给的最新资料覆盖本地的 (用户名除外)。需要真实数据库; 用户按本次运行
// 独有的上游 subject 建, 结束按 internal_id 删。

// profileFixture 一个刚建好的账号。
func profileFixture(t *testing.T) (*account.Service, *gorm.DB, account.UpstreamIdentity) {
	t.Helper()
	db := storagetest.Open(t)
	svc := account.NewService(storage.NewAccountStore(db))
	subject := fmt.Sprintf("profile-%d", time.Now().UnixNano())
	id := account.UpstreamIdentity{
		Provider: "testprovider", Subject: subject,
		Email: subject + "@example.test", EmailVerified: false,
		Name: "Old Name", AvatarURL: "https://img.example.test/old.png",
	}
	internalID := account.DeriveInternalID(id.Provider, id.Subject)
	t.Cleanup(func() {
		db.Exec("DELETE fi FROM federated_identities fi JOIN users u ON fi.user_id = u.id WHERE u.internal_id = ?", internalID)
		db.Exec("DELETE FROM users WHERE internal_id = ?", internalID)
	})
	if _, err := svc.ResolveUpstreamIdentity(t.Context(), id); err != nil {
		t.Fatalf("建号失败: %v", err)
	}
	return svc, db, id
}

// storedUser 从库里重新读 (不信 Resolve 返回的内存对象)。
func storedUser(t *testing.T, db *gorm.DB, id account.UpstreamIdentity) *account.User {
	t.Helper()
	u, err := storage.NewAccountStore(db).FirstUser(t.Context(), "internal_id = ?", account.DeriveInternalID(id.Provider, id.Subject))
	if err != nil || u == nil {
		t.Fatalf("读用户失败: %v", err)
	}
	return u
}

// TestLogin_资料随上游更新 ⭐ 上游改了邮箱、验证状态、名字、头像 → 下次登录后库里是新的;
// 用户名不变。
func TestLogin_资料随上游更新(t *testing.T) {
	svc, db, id := profileFixture(t)
	before := storedUser(t, db, id)

	id.Email = "renamed-" + id.Email
	id.EmailVerified = true
	id.Name = "New Name"
	id.AvatarURL = "https://img.example.test/new.png"
	got, err := svc.ResolveUpstreamIdentity(t.Context(), id)
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	after := storedUser(t, db, id)
	if after.Email != id.Email || !after.EmailVerified || after.Name != "New Name" || after.AvatarURL != id.AvatarURL {
		t.Errorf("库里的资料没更新: %+v", after)
	}
	if got.Email != id.Email || got.Name != "New Name" {
		t.Errorf("返回的用户还是旧资料: %+v", got)
	}
	if after.Username != before.Username || after.ID != before.ID || after.InternalID != before.InternalID {
		t.Errorf("用户名或标识被改了: 前 %q/%d, 后 %q/%d", before.Username, before.ID, after.Username, after.ID)
	}
}

// TestLogin_上游没给的资料 上游这次没给的: 邮箱存 NULL、未验证, 头像清空, 名字用用户名
// (与建号时同一个规则)。
func TestLogin_上游没给的资料(t *testing.T) {
	svc, db, id := profileFixture(t)

	id.Email, id.EmailVerified, id.Name, id.AvatarURL = "", false, "", ""
	if _, err := svc.ResolveUpstreamIdentity(t.Context(), id); err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	after := storedUser(t, db, id)
	if after.Email != "" || after.EmailVerified || after.AvatarURL != "" {
		t.Errorf("没给的资料没有清空: %+v", after)
	}
	if after.Name != after.Username {
		t.Errorf("没给名字时 name = %q, 期望用用户名 %q", after.Name, after.Username)
	}
	var nullEmails int64
	db.Table("users").Where("id = ? AND email IS NULL", after.ID).Count(&nullEmails)
	if nullEmails != 1 {
		t.Error("邮箱为空时库里应存 NULL (与建号时一致)")
	}
}

// TestLogin_封禁的账号不刷新资料 封禁的账号登录被拒, 资料也不动。
func TestLogin_封禁的账号不刷新资料(t *testing.T) {
	svc, db, id := profileFixture(t)
	before := storedUser(t, db, id)
	if err := db.Table("users").Where("id = ?", before.ID).Update("status", account.StatusBanned).Error; err != nil {
		t.Fatal(err)
	}
	id.Name = "Changed While Banned"
	if _, err := svc.ResolveUpstreamIdentity(t.Context(), id); err != account.ErrUserBanned {
		t.Fatalf("封禁账号登录: %v, 期望 ErrUserBanned", err)
	}
	if after := storedUser(t, db, id); after.Name != before.Name {
		t.Errorf("封禁的账号资料被改了: %q", after.Name)
	}
}

// TestLogin_只改了一项也更新 上游只改了某一项时也要写回 (逐项各登录一次)。
func TestLogin_只改了一项也更新(t *testing.T) {
	svc, db, id := profileFixture(t)
	steps := []struct {
		field  string
		change func(*account.UpstreamIdentity)
		check  func(*account.User) bool
	}{
		{"email", func(i *account.UpstreamIdentity) { i.Email = "only-email-" + i.Email }, func(u *account.User) bool { return u.Email == "only-email-"+id.Email }},
		{"email_verified", func(i *account.UpstreamIdentity) { i.EmailVerified = true }, func(u *account.User) bool { return u.EmailVerified }},
		{"name", func(i *account.UpstreamIdentity) { i.Name = "Only Name" }, func(u *account.User) bool { return u.Name == "Only Name" }},
		{"avatar_url", func(i *account.UpstreamIdentity) { i.AvatarURL = "https://img.example.test/only.png" }, func(u *account.User) bool { return u.AvatarURL == "https://img.example.test/only.png" }},
	}
	cur := id
	for _, s := range steps {
		s.change(&cur)
		if _, err := svc.ResolveUpstreamIdentity(t.Context(), cur); err != nil {
			t.Fatalf("%s: 登录失败: %v", s.field, err)
		}
		if u := storedUser(t, db, id); !s.check(u) {
			t.Errorf("只改了 %s, 库里没更新: %+v", s.field, u)
		}
	}
}
