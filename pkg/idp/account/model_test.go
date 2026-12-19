package account

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestUserUsable 「这个用户能不能用」只有一个判据: 存在且可用。
func TestUserUsable(t *testing.T) {
	var missing *User
	cases := []struct {
		name string
		u    *User
		want bool
	}{
		{"查不到 (nil)", missing, false},
		{"正常", &User{Enabled: true}, true},
		{"封禁", &User{Enabled: false}, false},
		{"状态为空", &User{}, false},
	}
	for _, c := range cases {
		if got := c.u.Usable(); got != c.want {
			t.Errorf("%s: Usable() = %v, 期望 %v", c.name, got, c.want)
		}
	}
}

// TestUser_日志脱敏 *User 与 User 交给 slog 时, 编号、稳定键、用户名与资料都不出现。
func TestUser_日志脱敏(t *testing.T) {
	u := User{ID: "user-id-SECRET1", InternalID: "internal-SECRET2", Username: "name-SECRET3", Email: "SECRET4@example.test",
		Name: "SECRET5", AvatarURL: "https://img.example.test/SECRET6", Enabled: true}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("登录", "user", &u, "value", u)
	var nilUser *User
	logger.Info("没有用户", "user", nilUser)
	if strings.Contains(buf.String(), "SECRET") {
		t.Errorf("日志里出现了用户的字段: %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"enabled":true`) {
		t.Errorf("日志里没有 enabled: %s", buf.String())
	}
}
