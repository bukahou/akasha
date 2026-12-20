package passwordhash

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id 的 PHC 字符串: $argon2id$v=19$m=<KiB>,t=<次数>,p=<并行度>$<盐>$<哈希> (base64 无填充)。
const (
	argon2Prefix  = "$argon2id$"
	argon2Version = argon2.Version // 19
	saltBytes     = 16
	keyBytes      = 32
	// 解析时参数的绝对上限 (超出的不是认得出的哈希); 校验时另按当前参数的倍数限制 (Hasher.storedParamsAllowed)。
	maxMemoryKiB = 1 << 20 // 1 GiB
	maxTime      = 64
	maxThreads   = 64
)

// argon2Params argon2id 的参数。
type argon2Params struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
}

// work 一次计算的工作量, 按「内存 KiB × 遍数」估 (argon2 每一遍把整块内存填一次)。
func (p argon2Params) work() uint64 { return uint64(p.memory) * uint64(p.time) }

func (p argon2Params) valid() bool {
	return p.time >= 1 && p.time <= maxTime && p.threads >= 1 && p.threads <= maxThreads &&
		p.memory >= 8*uint32(p.threads) && p.memory <= maxMemoryKiB
}

// argon2Hash 解析好的一行 argon2id 哈希。
type argon2Hash struct {
	params argon2Params
	salt   []byte
	key    []byte
}

// parseArgon2 认出 argon2id 的 PHC 字符串; 认不出时 ok 为 false。
func parseArgon2(s string) (argon2Hash, bool) {
	rest, ok := strings.CutPrefix(s, argon2Prefix)
	if !ok {
		return argon2Hash{}, false
	}
	parts := strings.Split(rest, "$")
	if len(parts) != 4 || parts[0] != "v="+strconv.Itoa(argon2Version) {
		return argon2Hash{}, false
	}
	var p argon2Params
	for _, kv := range strings.Split(parts[1], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return argon2Hash{}, false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return argon2Hash{}, false
		}
		switch k {
		case "m":
			p.memory = uint32(n)
		case "t":
			p.time = uint32(n)
		case "p":
			if n > maxThreads {
				return argon2Hash{}, false
			}
			p.threads = uint8(n)
		default:
			return argon2Hash{}, false
		}
	}
	if !p.valid() {
		return argon2Hash{}, false
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return argon2Hash{}, false
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[3])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return argon2Hash{}, false
	}
	return argon2Hash{params: p, salt: salt, key: key}, true
}

// format 编码成 PHC 字符串。
func (h argon2Hash) format() string {
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s", argon2Prefix, argon2Version,
		h.params.memory, h.params.time, h.params.threads,
		base64.RawStdEncoding.EncodeToString(h.salt), base64.RawStdEncoding.EncodeToString(h.key))
}

// matches 对 plain 重算一次并定时比对。
func (h argon2Hash) matches(plain []byte) bool {
	got := argon2.IDKey(plain, h.salt, h.params.time, h.params.memory, h.params.threads, uint32(len(h.key)))
	return subtle.ConstantTimeCompare(got, h.key) == 1
}

// newArgon2 用新的随机盐对 plain 算一行哈希。
func newArgon2(p argon2Params, plain []byte) (argon2Hash, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return argon2Hash{}, fmt.Errorf("生成盐失败: %w", err)
	}
	return argon2Hash{params: p, salt: salt, key: argon2.IDKey(plain, salt, p.time, p.memory, p.threads, keyBytes)}, nil
}
