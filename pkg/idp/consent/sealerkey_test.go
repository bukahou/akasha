package consent

import (
	"encoding/hex"
	"testing"
)

// 两种 cookie 的加密密钥是固定值: 标签或算法一变, 发版那一刻正开着的同意页与「已授权的应用」页全部失效。
// 期望值按 RFC 5869 另行算出, 不借用被测代码。
func TestNewSealer_固定值(t *testing.T) {
	for info, want := range map[string]string{
		consentCookieInfo: "1e5a9572a5d20539084c5e6601cb3bd1fd0905eae8640e2cce04fa5022d89734",
		accountCookieInfo: "e3db6c6f83a3ca0329c4f3fa5842ea148c05f239da4ffcb5910815be4ecc4693",
	} {
		s, err := newSealer("0123456789abcdef0123456789abcdef", info)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(s.key); got != want {
			t.Errorf("%s: %s, 期望 %s", info, got, want)
		}
	}
}
