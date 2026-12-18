package account

import "testing"

// TestProfileFrom 建号与登录共用的规则 (纯函数)。
func TestProfileFrom(t *testing.T) {
	p := profileFrom(UpstreamIdentity{Email: "a@example.test", EmailVerified: true, Name: "A", AvatarURL: "https://img.example.test/a"}, "user_a")
	if p != (Profile{Email: "a@example.test", EmailVerified: true, Name: "A", AvatarURL: "https://img.example.test/a"}) {
		t.Errorf("profileFrom = %+v", p)
	}
	if p := profileFrom(UpstreamIdentity{}, "user_a"); p != (Profile{Name: "user_a"}) {
		t.Errorf("什么都没给时 = %+v, 期望只有名字 (用用户名)", p)
	}
}
