package idp

import (
	"encoding/hex"
	"testing"
)

// 由 Secret 派生的密钥是固定值: 标签或算法一变, 发版那一刻正在重用宽限里的续期被当成重放。期望值按 RFC 5869 另行算出, 不借用被测代码。
// (同意页与往返状态的 cookie 密钥在 consent、rp 各自的测试里钉住。)
func TestDeriveKey_固定值(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	for info, want := range map[string]string{
		refreshReuseInfo: "3f1218cd078da76083edf93b41379406cf59cea5a999aefc3edb739d544a7d22",
	} {
		got := hex.EncodeToString(deriveKey(secret, info))
		if got != want {
			t.Errorf("%s: %s, 期望 %s", info, got, want)
		}
	}
}
