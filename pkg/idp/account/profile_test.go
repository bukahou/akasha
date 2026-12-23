package account

import "testing"

// TestNewProfile 建号时的规则 (纯函数)。
func TestNewProfile(t *testing.T) {
	p := newProfile(cleanUpstreamProfile(UpstreamIdentity{Email: "a@example.test", EmailVerified: true, Name: "A", AvatarURL: "https://img.example.test/a"}), "user_a")
	if p != (Profile{Email: "a@example.test", EmailVerified: true, Name: "A", AvatarURL: "https://img.example.test/a"}) {
		t.Errorf("newProfile = %+v", p)
	}
	if p := newProfile(cleanUpstreamProfile(UpstreamIdentity{}), "user_a"); p != (Profile{Name: "user_a"}) {
		t.Errorf("什么都没给时 = %+v, 期望只有名字 (用用户名)", p)
	}
}
