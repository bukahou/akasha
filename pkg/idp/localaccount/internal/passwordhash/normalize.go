package passwordhash

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/text/secure/precis"
)

// Normalize 按 PRECIS OpaqueString (RFC 8265) 规范化口令: 其中的 Unicode 规范化就是 NFC;
// 空串与含不允许字符 (控制字符等) 的输入返回错误。
func Normalize(plain string) (string, error) {
	return precis.OpaqueString.String(plain)
}

// randomSecret 假哈希的明文: 32 字节随机数的 base64 (43 字节, 在 bcrypt 的 72 字节以内)。
func randomSecret() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("生成假哈希的明文失败: %w", err)
	}
	return []byte(base64.RawStdEncoding.EncodeToString(b)), nil
}
