package storage

import (
	"testing"
	"time"
)

// TestUserRow_状态映射 users.status → 库看到的「能不能用」: 只有 active 能用, 别的 (含空与没见过的值) 都不能。
// 与改动前 account.User.Usable 的判据 (状态等于 active) 相同。
func TestUserRow_状态映射(t *testing.T) {
	for status, want := range map[string]bool{
		statusActive: true,
		statusBanned: false,
		"":           false,
		"deleted":    false,
		"ACTIVE":     false,
	} {
		if got := (&userRow{Status: status}).toUser(); got.Enabled != want || got.Usable() != want {
			t.Errorf("状态 %q: Enabled = %v, Usable = %v, 期望 %v", status, got.Enabled, got.Usable(), want)
		}
	}
}

// TestUserRow_来回转换不丢值 行 → 库的用户 → 行: 库认识的字段原样回来, 状态按能不能用写回。
func TestUserRow_来回转换不丢值(t *testing.T) {
	for _, status := range []string{statusActive, statusBanned} {
		row := userRow{
			ID: 42, InternalID: "0000000000000000000000000000000000000000000000000000000000000001",
			Username: "someone", Email: "someone@example.test", EmailVerified: true,
			Name: "Some One", AvatarURL: "https://example.test/a.png", Status: status,
			CreatedAt: time.Unix(1700000000, 0), UpdatedAt: time.Unix(1700000001, 0),
		}
		back := userRowFrom(row.toUser())
		// 时间戳不进库的类型, 由 GORM 在写入时填
		back.CreatedAt, back.UpdatedAt = row.CreatedAt, row.UpdatedAt
		if back != row {
			t.Errorf("状态 %s 来回一趟变了\n  原来: %+v\n  回来: %+v", status, row, back)
		}
	}
}
