package account

import "testing"

// TestUserUsable 「这个用户能不能用」只有一个判据: 存在且状态正常。
func TestUserUsable(t *testing.T) {
	var missing *User
	cases := []struct {
		name string
		u    *User
		want bool
	}{
		{"查不到 (nil)", missing, false},
		{"正常", &User{Status: StatusActive}, true},
		{"封禁", &User{Status: StatusBanned}, false},
		{"状态为空", &User{}, false},
	}
	for _, c := range cases {
		if got := c.u.Usable(); got != c.want {
			t.Errorf("%s: Usable() = %v, 期望 %v", c.name, got, c.want)
		}
	}
}
