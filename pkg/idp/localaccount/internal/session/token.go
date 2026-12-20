// Package session 会话的规则: refresh 令牌的生成与哈希、轮换结果的处置、吊销纪元的判定。
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// refreshTokenBytes refresh 令牌的随机字节数 (256 位)。下面「不用慢哈希」的论证全靠这个熵:
// 改成人能抄写的短码时必须同时换成慢哈希, 否则库泄露即可离线破解。
const refreshTokenBytes = 32

// NewRefreshToken 生成一个 refresh 令牌的明文 (只交给客户端; 存储只见哈希)。
// 格式是持久格式: 32 字节随机、base64url 无填充。
func NewRefreshToken() (string, error) {
	b := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成 refresh 令牌失败: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashRefreshToken 存储用的哈希: SHA-256 的 32 字节原值 (持久格式)。
//
// 不用慢哈希、不加盐: 慢哈希防的是低熵秘密的离线爆破, 2^256 的随机数不在此列; 盐防的是彩虹表,
// 而且加盐会让「按哈希查一行」退化成全表扫描。
func HashRefreshToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
