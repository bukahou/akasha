package verification

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"math/big"
	"strings"
)

// Hash 存储用的哈希: HMAC-SHA256(密钥, 用途 \0 主体 \0 码)。用途与主体参与输入, 同一个码在不同用途、
// 不同主体下哈希不同。这个格式是持久格式, 改了就认不出在途的码。
func Hash(key []byte, purpose, subject, code string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write([]byte(subject))
	mac.Write([]byte{0})
	mac.Write([]byte(code))
	return mac.Sum(nil)
}

// GenerateCode 6 位数字 (crypto/rand, 保留前导零)。
func GenerateCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("生成验证码失败: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// setupCodeBytes 设定码的随机字节数 (128 位)。
const setupCodeBytes = 16

// GenerateSetupCode 设定码: 128 位随机数的 base32 (大写字母与 2–7, 26 个字符, 无填充)。
func GenerateSetupCode() (string, error) {
	b := make([]byte, setupCodeBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成设定码失败: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// canonical 核对前统一码的写法: 设定码不分大小写、去掉空格与连字符; 链接的随机串不像样的当成空串 (不去查库); 数字码原样。
func (c *Codes) canonical(code string) string {
	switch c.o.Format {
	case FormatLink:
		if !linkTokenShape(code) {
			return ""
		}
		return code
	case FormatDigits:
		return code
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == '-':
			return -1
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, code)
}

func (c *Codes) generate() (string, error) {
	switch c.o.Format {
	case FormatSetup:
		return GenerateSetupCode()
	case FormatDigits:
		return GenerateCode()
	default:
		return "", fmt.Errorf("%w: 链接的随机串用 IssueLink 写入", ErrConfig)
	}
}
