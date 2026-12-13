package client

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// # secret_hash 的两种存法
//
//	bcrypt   "$2a$10$…" 等, bcrypt 自己的格式
//	SHA-256  "sha256:" + 64 位小写十六进制 (SHA-256(client_secret) 的值)
//
// 加载时两种都认, 一眼就能分辨: bcrypt 以 "$2" 开头, SHA-256 以 "sha256:" 开头。
//
// # 为什么可以不用 bcrypt
//
// bcrypt 故意算得慢, 为的是让猜【低强度】口令变贵。client_secret 不是人记的口令, 而是
// 机器生成的长随机串: 猜中它的难度来自它本身的长度 (32 字节随机 = 256 位), 不靠哈希
// 慢。哈希算得慢在这里只带来一个后果 —— client_id 是公开的, 谁都能拿它刷 /token,
// 每个请求逼服务端做一次 bcrypt。SHA-256 去掉了这份可以被放大的计算。
//
// ⚠️ 前提: secret 必须是高强度随机串 (至少 32 字节随机, 例如 openssl rand -hex 32)。
// 人编的、短的 secret 一旦哈希泄漏, SHA-256 挡不住离线猜测 —— 这种 secret 只能用 bcrypt。
// 从哈希本身看不出 secret 的强度, 加载时也无从检查; 生成工具 (scripts/secrethash)
// 拒绝短于 MinSHA256SecretLength 的输入, 这是唯一能检查的地方。
//
// 比对用常数时间: 先把交来的 secret 算成 SHA-256 再与登记值比, 两边长度固定,
// 耗时与交来的内容无关。

// sha256SecretPrefix SHA-256 存法的前缀。
const sha256SecretPrefix = "sha256:"

// MinSHA256SecretLength 生成 SHA-256 存法时 secret 至少要有的字符数。
// 32 个字符的十六进制随机串只有 128 位, 已经是下限; 推荐 openssl rand -hex 32 (64 个字符)。
const MinSHA256SecretLength = 32

// SHA256SecretHash secret 的 SHA-256 存法: "sha256:" + 64 位小写十六进制。
func SHA256SecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return sha256SecretPrefix + hex.EncodeToString(sum[:])
}

// isSHA256SecretHash 是否是 SHA-256 存法: 前缀之后恰好 64 位小写十六进制。
// 只认小写: 同一个值只有一种写法, 比对时不必再做大小写规整。
func isSHA256SecretHash(hash string) bool {
	digest, ok := strings.CutPrefix(hash, sha256SecretPrefix)
	if !ok || len(digest) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// isBcryptHash secret_hash 是否是 bcrypt 能解析的哈希 (版本前缀、cost 在 4–31、长度够)。
// 判据就是 bcrypt 自己读哈希的那一步 (bcrypt.Cost), 不另写一份格式。
func isBcryptHash(hash string) bool {
	_, err := bcrypt.Cost([]byte(hash))
	return err == nil
}

// isSecretHash secret_hash 是否是认得的存法之一。
//
// 校验它的真实目的不是防伪造, 而是抓一类最容易犯的错:
// 有人把【明文 secret】直接粘进了 yaml —— 明文既不是 bcrypt 能读的哈希, 也不带
// "sha256:" 前缀 (64 位十六进制的明文同样被拒), 在这里被拒, 就不会带着一个永远
// 验不过的"哈希"上线, 更不会把明文留在 git 历史里。
func isSecretHash(hash string) bool {
	return isSHA256SecretHash(hash) || isBcryptHash(hash)
}

// secretMatches 交来的 secret 与登记的哈希是否相符。哈希的存法在加载时已校验过。
func secretMatches(hash, secret string) bool {
	if digest, ok := strings.CutPrefix(hash, sha256SecretPrefix); ok {
		want, err := hex.DecodeString(digest)
		if err != nil {
			return false
		}
		got := sha256.Sum256([]byte(secret))
		return subtle.ConstantTimeCompare(got[:], want) == 1
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(secret)) == nil
}
