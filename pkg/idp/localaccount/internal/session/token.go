// Package session 会话的规则: refresh 令牌的格式与哈希、轮换结果的处置、吊销纪元的判定。
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"

	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
)

// refresh 令牌 = 家族密钥 + "." + 本次随机数, 各 32 字节随机、base64url 无填充 (43 个字符)。
//
// 家族密钥在一条会话里从建立到结束不变: 续期只换后一半。所以这条会话发过的任何一张令牌再拿来用都认得出归属, 不论中间又续过
// 几次 —— 只记「上一张」的话, 偷到令牌的人自己先续两次, 本人再来就查无来历。
// 它不能用会话编号代替: 编号出现在 access 令牌的 sid 与会话列表里, 知道编号的人拼一张假令牌就能让别人的会话全部吊销。
//
// 只有一段的是 gokit localauth 签的旧令牌 (32 字节随机、43 个字符), 照样认; 续一次就换成现在的格式。
const (
	// partBytes 每一段的随机字节数 (256 位)。下面「不用慢哈希」的论证靠这个熵: 改成人能抄写的短码时必须同时换成慢哈希,
	// 否则库泄露即可离线破解。
	partBytes = 32
	// partChars 一段编码之后的字符数
	partChars = 43
	separator = '.'
)

// RefreshToken 一张 refresh 令牌的明文 (只交给客户端; 存储只见哈希)。零值不是令牌。
// 打印、写日志时只显示占位的文字: 明文要显式调 Plaintext 才拿得到。
type RefreshToken struct {
	// family 家族密钥; 空 = gokit 的旧令牌, 没有家族
	family string
	secret string
}

// RefreshHashes 一张 refresh 令牌交给存储的样子: 各是 SHA-256 的 32 字节原值 (持久格式)。
type RefreshHashes struct {
	// Token 整张令牌的哈希
	Token []byte
	// Family 家族密钥的哈希; gokit 的旧令牌没有家族, 为空
	Family []byte
}

// NewRefreshToken 生成一张新家族的令牌 (建会话时)。
func NewRefreshToken() (RefreshToken, error) { return RefreshToken{}.Next() }

// Next 同一条会话的下一张: 家族不变, 换一个随机数。旧格式的 (与零值) 没有家族, 这时起一个新的。
func (t RefreshToken) Next() (RefreshToken, error) {
	next := RefreshToken{family: t.family}
	for _, part := range []*string{&next.family, &next.secret} {
		if *part != "" {
			continue
		}
		b := make([]byte, partBytes)
		if _, err := rand.Read(b); err != nil {
			return RefreshToken{}, fmt.Errorf("生成 refresh 令牌失败: %w", err)
		}
		*part = base64.RawURLEncoding.EncodeToString(b)
	}
	return next, nil
}

// ParseRefreshToken 认长度与字符集, 不认的返回 false: 随便填的值不必去查库。标准库的 base64 解码会跳过换行,
// 所以逐个字符核对, 不靠它判断。
func ParseRefreshToken(s string) (RefreshToken, bool) {
	switch {
	case len(s) == partChars && isPart(s):
		return RefreshToken{secret: s}, true
	case len(s) == 2*partChars+1 && s[partChars] == separator && isPart(s[:partChars]) && isPart(s[partChars+1:]):
		return RefreshToken{family: s[:partChars], secret: s[partChars+1:]}, true
	}
	return RefreshToken{}, false
}

// Successor 同一条会话的下一张, 由服务端的密钥 key 从这一张算出来 (续期的重用宽限开着时, 见 refreshreuse): 同一张再来,
// 算出的就是同一张。旧格式的没有家族, 家族也由它算出。
func (t RefreshToken) Successor(key []byte) RefreshToken {
	return t.derived(key, "session-refresh-secret")
}

// ElevatedSuccessor 提升会话时的下一张, 同样由 key 算出, 但与 Successor 不是同一张: 从当前的那一张就分得出换掉 t 的是续期还是提升。
// 提升要换令牌, 正是为了让之前被偷走的那一张用不了 —— 拿 t 来续期的不能得到它。
func (t RefreshToken) ElevatedSuccessor(key []byte) RefreshToken {
	return t.derived(key, "session-elevate-secret")
}

func (t RefreshToken) derived(key []byte, secretPurpose string) RefreshToken {
	derive := func(purpose string) string {
		return base64.RawURLEncoding.EncodeToString(refreshreuse.Derive(key, purpose, t.Plaintext()))
	}
	next := RefreshToken{family: t.family, secret: derive(secretPurpose)}
	if next.family == "" {
		next.family = derive("session-refresh-family")
	}
	return next
}

func isPart(s string) bool {
	for _, c := range []byte(s) {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// Plaintext 交给客户端的文字。
func (t RefreshToken) Plaintext() string {
	if t.family == "" {
		return t.secret
	}
	return t.family + string(separator) + t.secret
}

// Hashes 存储用的哈希。
//
// 不用慢哈希、不加盐: 慢哈希防的是低熵秘密的离线爆破, 2^256 的随机数不在此列; 盐防的是彩虹表,
// 而且加盐会让「按哈希查一行」退化成全表扫描。
func (t RefreshToken) Hashes() RefreshHashes {
	h := RefreshHashes{Token: sha256Sum(t.Plaintext())}
	if t.family != "" {
		h.Family = sha256Sum(t.family)
	}
	return h
}

func sha256Sum(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

const redactedToken = "[refresh 令牌]"

func (RefreshToken) String() string       { return redactedToken }
func (RefreshToken) GoString() string     { return redactedToken }
func (RefreshToken) LogValue() slog.Value { return slog.StringValue(redactedToken) }
