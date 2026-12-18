package storage

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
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
		back, err := userRowFrom(row.toUser())
		if err != nil {
			t.Fatal(err)
		}
		// 时间戳不进库的类型, 由 GORM 在写入时填
		back.CreatedAt, back.UpdatedAt = row.CreatedAt, row.UpdatedAt
		if back != row {
			t.Errorf("状态 %s 来回一趟变了\n  原来: %+v\n  回来: %+v", status, row, back)
		}
	}
}

// TestUserRow_新建的用户没有编号 建号时库给的用户还没有编号: 行的主键留 0, 由数据库分配。
func TestUserRow_新建的用户没有编号(t *testing.T) {
	row, err := userRowFrom(&account.User{Enabled: true})
	if err != nil || row.ID != 0 || row.Status != statusActive {
		t.Errorf("新建: %+v (%v), 期望主键 0、状态 active", row, err)
	}
	if _, err := userRowFrom(&account.User{ID: "u-1"}); !errors.Is(err, errInvalidUserID) {
		t.Errorf("编号不是本服务的格式: %v, 期望 errInvalidUserID", err)
	}
}

// TestRows_来回转换不丢值 行 ↔ 库的记录: 每个字段都填上非零值来回一趟, 原样回来。
// 字段由反射逐个填, 库或表里新加的字段这里自动覆盖到 —— 转换函数没跟上时这里会红。
func TestRows_来回转换不丢值(t *testing.T) {
	t.Run("授权码", func(t *testing.T) {
		var lib op.AuthCode
		fillAll(t, &lib)
		row, err := authCodeRowFrom(&lib)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "库 → 行 → 库", *row.toAuthCode(), lib)
		var r authCodeRow
		fillAll(t, &r)
		back, err := authCodeRowFrom(r.toAuthCode())
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "行 → 库 → 行", back, r)
	})
	t.Run("refresh", func(t *testing.T) {
		var lib op.RefreshToken
		fillAll(t, &lib)
		row, err := refreshTokenRowFrom(&lib)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "库 → 行 → 库", *row.toRefreshToken(), lib)
		var r refreshTokenRow
		fillAll(t, &r)
		back, err := refreshTokenRowFrom(r.toRefreshToken())
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "行 → 库 → 行", back, r)
	})
	t.Run("上游身份关联", func(t *testing.T) {
		var lib account.FederatedIdentity
		fillAll(t, &lib)
		row, err := identityRowFrom(&lib)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "库 → 行 → 库", *row.toIdentity(), lib)
		var r federatedIdentityRow
		fillAll(t, &r)
		back, err := identityRowFrom(r.toIdentity())
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "行 → 库 → 行", back, r)
	})
	t.Run("同意记录", func(t *testing.T) {
		var lib consent.Record
		fillAll(t, &lib)
		row, err := consentRowFrom(&lib)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "库 → 行 → 库", row.toRecord(), lib)
		var r consentRow
		fillAll(t, &r)
		rec := r.toRecord()
		back, err := consentRowFrom(&rec)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "行 → 库 → 行", back, r)
	})
	t.Run("用户 (库 → 行 → 库)", func(t *testing.T) {
		var lib account.User
		fillAll(t, &lib)
		row, err := userRowFrom(&lib)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, "库 → 行 → 库", *row.toUser(), lib)
	})
	t.Run("库的记录里用户编号不是本服务的格式: 不转换", func(t *testing.T) {
		const bad = account.UserID("not-a-number")
		if _, err := authCodeRowFrom(&op.AuthCode{UserID: bad}); !errors.Is(err, errInvalidUserID) {
			t.Errorf("授权码: %v", err)
		}
		if _, err := refreshTokenRowFrom(&op.RefreshToken{UserID: bad}); !errors.Is(err, errInvalidUserID) {
			t.Errorf("refresh: %v", err)
		}
		if _, err := identityRowFrom(&account.FederatedIdentity{UserID: bad}); !errors.Is(err, errInvalidUserID) {
			t.Errorf("上游身份关联: %v", err)
		}
		if _, err := consentRowFrom(&consent.Record{UserID: bad}); !errors.Is(err, errInvalidUserID) {
			t.Errorf("同意记录: %v", err)
		}
	})
}

// fillAll 把 v (指向结构体) 的每个字段填成非零值; 用户编号两边填同一个编号 (库里 "42", 表里 42)。
// 遇到不认识的字段类型直接失败, 免得新字段被悄悄跳过。
func fillAll(t *testing.T, v any) {
	t.Helper()
	rv := reflect.ValueOf(v).Elem()
	at := time.Unix(1700000000, 0)
	for i := range rv.NumField() {
		f, name := rv.Field(i), rv.Type().Field(i).Name
		switch {
		case f.Type() == reflect.TypeOf(account.UserID("")):
			f.SetString("42")
		case name == "UserID" && f.Kind() == reflect.Int64:
			f.SetInt(42)
		case f.Type() == reflect.TypeOf(time.Time{}):
			f.Set(reflect.ValueOf(at.Add(time.Duration(i) * time.Second)))
		case f.Type() == reflect.TypeOf(&time.Time{}):
			ti := at.Add(time.Duration(i) * time.Minute)
			f.Set(reflect.ValueOf(&ti))
		case f.Kind() == reflect.String:
			f.SetString("value-of-" + name)
		case f.Kind() == reflect.Int64:
			f.SetInt(int64(100 + i))
		case f.Kind() == reflect.Bool:
			f.SetBool(true)
		default:
			t.Fatalf("%s.%s 的类型 %s 没有填法", rv.Type().Name(), name, f.Type())
		}
	}
}

func mustEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s 变了\n  得到: %+v\n  期望: %+v", what, got, want)
	}
}
