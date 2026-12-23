// Package device 登录过的设备凭据: 一个账号在一台设备上走完过一次登录之后, 应用替它存在那台设备上的一小段文字。
//
// 它不能代替口令, 只决定输错的次数记在哪: 带着它的计在这台设备自己的键上, 别人在别处怎么输错都锁不住这台设备。不存库,
// 真假只凭密钥核对。里面没有用户编号; 只对签给的那个账号有效。
//
// 一份凭据是定长的 57 字节, 写成 base64url (76 个字符):
//
//	版本 (1) | 随机数 (16) | 签发时刻的 Unix 秒 (8, 大端) | HMAC-SHA256 (32)
//
// HMAC 的输入是 用途 | 前 25 字节 | 用户编号: 只有用户编号不定长, 而且在最后, 拼不出歧义。
package device

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

const (
	// TTL 一份凭据签发之后多久有效 (每次走完登录换新的)。
	TTL = 180 * 24 * time.Hour
	// MaxHeld 一段文字里最多几份: 一台设备上可以有几个账号。
	MaxHeld = 5
	// MinKeyBytes 密钥的最短长度。
	MinKeyBytes = 32

	version      = 1
	nonceBytes   = 16
	signedBytes  = 1 + nonceBytes + 8
	rawBytes     = signedBytes + sha256.Size
	encodedBytes = (rawBytes*8 + 5) / 6
	separator    = "."
	// MaxTextBytes 一段文字最长多少字节: 更长的整段不看。
	MaxTextBytes = MaxHeld*encodedBytes + (MaxHeld-1)*len(separator)

	// clockSkew 签发时刻允许比现在晚多少 (多台机器之间的时钟差)。
	clockSkew = time.Minute
	purpose   = "akasha-idp/localaccount/device/v1\x00"
)

var encoding = base64.RawURLEncoding.Strict()

// Keys 签发只用 Current; 核对先试 Current, 再试 Previous。
type Keys struct {
	Current  []byte
	Previous [][]byte
}

// On 开着没有。
func (k Keys) On() bool { return len(k.Current) > 0 }

// Credential 核对过的一份凭据。
type Credential struct {
	raw [rawBytes]byte
}

func (c Credential) signed() []byte { return c.raw[:signedBytes] }
func (c Credential) nonce() []byte  { return c.raw[1 : 1+nonceBytes] }

func (c Credential) issuedAt() time.Time {
	return time.Unix(int64(binary.BigEndian.Uint64(c.raw[1+nonceBytes:signedBytes])), 0)
}

// ID 这份凭据的编号, 给计数与待用的码当键: 随机数的摘要。从它还原不出凭据; 换新一次就换一个。
func (c Credential) ID() string {
	sum := sha256.Sum256(c.signed())
	return hex.EncodeToString(sum[:16])
}

// Bind 把一段内容 (地址) 绑在这份凭据上: 只有拿着凭据的人对得出来, 光看存储里的这个值, 猜不出内容 (随机数不在存储里)。
func (c Credential) Bind(content string) string {
	mac := hmac.New(sha256.New, c.nonce())
	mac.Write([]byte(content))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// live 签发时刻说得通、还没过期。
func (c Credential) live(now time.Time) bool {
	at := c.issuedAt()
	return !at.After(now.Add(clockSkew)) && now.Before(at.Add(TTL))
}

func sign(key, signed []byte, userID string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write(signed)
	mac.Write([]byte(userID))
	return mac.Sum(nil)
}

// signedFor 是不是签给 userID 的。每一把密钥都算一遍: 做多少工作只看文字里有几份、有几把密钥, 不看是不是这个账号的。
func (k Keys) signedFor(c Credential, userID string) bool {
	ok := false
	for _, key := range append([][]byte{k.Current}, k.Previous...) {
		ok = hmac.Equal(sign(key, c.signed(), userID), c.raw[signedBytes:]) || ok
	}
	return ok && userID != ""
}

// parse 文字里形状对、没过期的那几份 (原来的次序); 总长超过上限的整段当没有。
func parse(text string, now time.Time) []Credential {
	if text == "" || len(text) > MaxTextBytes {
		return nil
	}
	var out []Credential
	for part := range strings.SplitSeq(text, separator) {
		if len(part) != encodedBytes {
			continue
		}
		raw, err := encoding.DecodeString(part)
		if err != nil || len(raw) != rawBytes || raw[0] != version {
			continue
		}
		c := Credential{raw: [rawBytes]byte(raw)}
		if c.live(now) {
			out = append(out, c)
		}
	}
	return out
}

// Plausible 这段文字里有没有形状对、没过期的 (真假要知道是哪个账号才核对得出来)。
func (k Keys) Plausible(text string, now time.Time) bool {
	return k.On() && len(parse(text, now)) > 0
}

// Find 找出签给 userID 的那一份; 几份都是它的时取最新的。没开、没有、过期、改过、是别的账号的都是 false; 签发时刻早于 since
// (账号最近一次设口令的时刻; 零值 = 不比) 的也是。
func (k Keys) Find(text, userID string, since, now time.Time) (Credential, bool) {
	if !k.On() {
		return Credential{}, false
	}
	var found Credential
	ok := false
	for _, c := range parse(text, now) {
		if k.signedFor(c, userID) && !c.issuedAt().Before(since) && (!ok || c.issuedAt().After(found.issuedAt())) {
			found, ok = c, true
		}
	}
	return found, ok
}

// Renew 走完一次登录之后设备该存的整段文字: 新签一份给 userID, 换掉它自己原来的; 别的账号的留着 (认不出是谁的, 只要形状对、
// 没过期), 装满了丢最旧的。没开时为空串。
func (k Keys) Renew(text, userID string, now time.Time) string {
	if !k.On() || userID == "" {
		return ""
	}
	fresh := k.issue(userID, now)
	others := slices.DeleteFunc(parse(text, now), func(c Credential) bool { return k.signedFor(c, userID) })
	slices.SortStableFunc(others, func(a, b Credential) int { return cmp.Compare(b.issuedAt().Unix(), a.issuedAt().Unix()) })
	parts := []string{encoding.EncodeToString(fresh.raw[:])}
	for _, c := range others[:min(len(others), MaxHeld-1)] {
		parts = append(parts, encoding.EncodeToString(c.raw[:]))
	}
	return strings.Join(parts, separator)
}

func (k Keys) issue(userID string, now time.Time) Credential {
	var c Credential
	c.raw[0] = version
	_, _ = rand.Read(c.raw[1 : 1+nonceBytes]) // 不会失败: 取不到随机数时整个进程退出 (crypto/rand 的约定)
	// 签发时刻进到整秒: 设口令的同时签的这一份不能早于「设口令的时刻」, 而那个时刻在应用的表里可能进位成了下一秒 (见 Find 的 since)
	issued := now.Truncate(time.Second)
	if issued.Before(now) {
		issued = issued.Add(time.Second)
	}
	binary.BigEndian.PutUint64(c.raw[1+nonceBytes:signedBytes], uint64(issued.Unix()))
	copy(c.raw[signedBytes:], sign(k.Current, c.signed(), userID))
	return c
}
