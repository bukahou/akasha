// Package refreshreuse 续期的重用宽限: 刚换掉的那一张 refresh 在几秒内又来, 交回已经发过的同一张, 不当重放。
// 签发 (op) 与本地账号 (localaccount) 两边共用同一套规则; 只用标准库。
//
// 宽限开着时, 下一张不是随机数, 而是服务端用自己的密钥从交来的那一张算出来的 (Derive)。所以同一张在宽限期内再来, 算出的
// 就是上一次已经发出去的那一张: 不写库, 一条会话不会分叉成两条 —— 两个请求同时续期, 两边拿到的一样, 之后谁来续都对得上。
// 知道旧的那一张、不知道密钥的人算不出下一张。
//
// 宽限只给「刚换掉的那一张」、只在它的下一张还没被用过时, 从换掉的那一刻算起、中途再来不顺延。其余照旧是重放。
package refreshreuse

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

const (
	// MaxGrace 宽限期的上限。它只为接住「没收到响应就重试」与「几个请求同时续期」, 用不了更久; 越长, 偷到旧令牌的人能悄悄用它的
	// 时间越长。
	MaxGrace = time.Minute
	// minGrace 开着时的下限: 换掉的时刻存成整秒, 不足一秒的宽限等于没开。
	minGrace = time.Second
	// clockSkew 换掉的时刻可以比这边的钟晚多少。几个请求同时来, 抢先换掉的那一个取时刻可能比这一个晚一点 (或在钟快一点的另一台
	// 机器上), 跨过整秒时就成了「换掉在现在之后」; 当成重放的话, 同时续期照样会掉线。晚得更多的是钟不对, 不给宽限。
	clockSkew = 5 * time.Second
	// MinKeyBytes 派生用的密钥的最短长度: HMAC-SHA256 的密钥至少与输出等长才不削弱它。
	MinKeyBytes = 32
)

// ErrGrace 宽限期不合法。
var ErrGrace = errors.New("续期的重用宽限期不合法")

// CheckGrace 0 = 不开; 开着时在 [1 秒, MaxGrace] 之内。
func CheckGrace(grace time.Duration) error {
	if grace == 0 || grace >= minGrace && grace <= MaxGrace {
		return nil
	}
	return fmt.Errorf("%w: %v 不在 %v 到 %v 之间 (0 = 不开)", ErrGrace, grace, minGrace, MaxGrace)
}

// Within 在 replacedAt 换掉的那一张, 到 now 还在不在宽限内。零值的时刻 (不是续期换掉的, 或存储不知道) 不在。
//
// 用严格小于: 刚好到期的那一刻起就按重放处理。时刻存成整秒时往早里截, 实际的宽限最多短一秒。
func Within(replacedAt, now time.Time, grace time.Duration) bool {
	return grace > 0 && !replacedAt.IsZero() && now.Before(replacedAt.Add(grace)) && !replacedAt.After(now.Add(clockSkew))
}

// Derive 从交来的令牌算出 32 字节: HMAC-SHA256(key, purpose \0 presented)。purpose 分开同一把密钥的不同用途 (不含 NUL)。
func Derive(key []byte, purpose, presented string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write([]byte(presented))
	return m.Sum(nil)
}
