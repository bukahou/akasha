package verification

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// 链接里的随机串 (FormatLink): 猜不中, 所以不按次数作废; 每一个各有自己的一行 (主体从它自己算出来), 后发的不顶掉先发的。
// 不必先知道是谁: 凭它自己就找得到那一行, 归谁写在附带数据里。

// linkTokenBytes 随机串的字节数 (192 位; 写成 base64url 是 32 个字符)。
const linkTokenBytes = 24

// GenerateLinkToken 一个新的随机串 (base64url, 放进网址不用转义)。
func GenerateLinkToken() string {
	b := make([]byte, linkTokenBytes)
	_, _ = rand.Read(b) // 不会失败: 取不到随机数时整个进程退出 (crypto/rand 的约定)
	return base64.RawURLEncoding.EncodeToString(b)
}

// linkTokenShape 是不是一个随机串的样子 (不是的不去查库)。
func linkTokenShape(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(linkTokenBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil
}

// LinkSubject 这个随机串的那一行的主体: 它的摘要 (NUL 开头, 与用户编号、地址不撞)。存储里没有随机串本身。
func LinkSubject(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "\x00link:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

// BindToLink 把一段内容 (地址) 绑在随机串上: 拿着随机串的人对得出来, 光看存储里的这个值猜不出内容。
func BindToLink(token, content string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(content))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// IssueLink 写入一个随机串 (先由 GenerateLinkToken 生成: 拼得成地址的才写)。
func (c *Codes) IssueLink(ctx context.Context, purpose, token, payload string) error {
	return c.write(ctx, purpose, LinkSubject(token), payload, token)
}
