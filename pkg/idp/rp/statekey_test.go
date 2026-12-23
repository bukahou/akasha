package rp

import (
	"encoding/hex"
	"testing"
	"time"
)

// 往返状态 cookie 的密钥是固定值: 标签或算法一变, 发版那一刻正在上游登录的人回来都会失败。
// 期望值按 RFC 5869 另行算出, 不借用被测代码。
func TestNewStateKeeper_密钥固定(t *testing.T) {
	k, err := newStateKeeper("0123456789abcdef0123456789abcdef", time.Minute, "p", "/", true, "")
	if err != nil {
		t.Fatal(err)
	}
	const want = "0e60c0cbf9753fdb56ead2d0113694415d2f309bf515061466bf4cb97c3fd47f"
	if got := hex.EncodeToString(k.key); got != want {
		t.Errorf("密钥 %s, 期望 %s", got, want)
	}
}
