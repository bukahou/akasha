package idp

import (
	"encoding/hex"
	"testing"
)

// 由 Secret 派生的各把密钥是固定值: 标签或算法一变, 发版那一刻正在途中的登录、同意、授权请求全部失效,
// 正在重用宽限里的续期被当成重放。期望值按 RFC 5869 另行算出, 不借用被测代码。
// (同意页与往返状态的 cookie 密钥在 consent、rp 各自的测试里钉住。)
func TestDeriveKey_固定值(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	seen := map[string]string{}
	for info, want := range map[string]string{
		parkedHandleInfo:  "83e3c071c6eb911eaf9a217ffebe475f4fd911e8fc79ff7ed5b4fd26254a0688",
		consentTicketInfo: "f5e1071d31cc9d336f5e50cc5246cc607b69a35cb32739adb8202fb222187a38",
		intentCookieInfo:  "e90e5343755aacd25127fd5f0de3f935c765fadaae519735dfffe4f930601220",
		refreshReuseInfo:  "3f1218cd078da76083edf93b41379406cf59cea5a999aefc3edb739d544a7d22",
	} {
		got := hex.EncodeToString(deriveKey(secret, info))
		if got != want {
			t.Errorf("%s: %s, 期望 %s", info, got, want)
		}
		if other, dup := seen[got]; dup {
			t.Errorf("%s 与 %s 派生出同一把密钥", info, other)
		}
		seen[got] = info
	}
}
