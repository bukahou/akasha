package messages

import "testing"

func TestEnums_不重复(t *testing.T) {
	seenP := map[Purpose]bool{}
	for _, p := range AllPurposes() {
		if p == "" || seenP[p] {
			t.Errorf("用途重复或为空: %q", p)
		}
		seenP[p] = true
	}
	seenN := map[Notice]bool{}
	for _, n := range AllNotices() {
		if n == "" || seenN[n] {
			t.Errorf("通知种类重复或为空: %q", n)
		}
		seenN[n] = true
	}
}

// 验证码的三个用途的字符串参与 HMAC 输入 (持久格式): 改了, 已有存储里在途的码就全部认不出。
func TestPurposes_持久格式(t *testing.T) {
	for p, want := range map[Purpose]string{
		PurposeRegister:        "register",
		PurposeRecoverPassword: "recover_password",
		PurposeChangeEmail:     "change_email",
	} {
		if string(p) != want {
			t.Errorf("用途 %q 被改成了 %q", want, p)
		}
	}
}
