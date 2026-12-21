package op

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// SignedIn 内置形里应用确认身份的事实: 什么时候认证的 (进 id_token 的 auth_time)、用了哪些方式 (amr)。
type SignedIn struct {
	At time.Time
	// AMR RFC 8176 的值 (pwd、otp、mfa……), 由应用给; 空 = 不写 amr (托管形与没给的应用, 令牌逐字不变)
	AMR []string
}

// # amr 跟着授权码与 refresh 的值走, 不进存储
//
// 内置形里应用给的 amr 要从签授权码一直活到换令牌、再到每次刷新。它写在授权码与 refresh 的值里:
// <随机串>~<值>~<值>…; 没有 amr 时值与原来逐字相同 (托管形不变)。存储只见值的哈希, 改了后缀就查不到那条记录 ——
// 所以哈希对上了, 后缀就是签发时写进去的。这样协议状态的存储 (GrantRecords) 不加任何字段, 已有的实现都不用改。
// 客户端看得到后缀 (amr 本来就写在给它的 id_token 里)。

// opaqueAMRSeparator 随机串 (十六进制) 与各个 amr 值之间的分隔: 不在两者的字符集里, 也是 URL 的非保留字符。
const opaqueAMRSeparator = "~"

// withAMR 授权码或 refresh 的值: 随机串, 有 amr (空格分隔) 时接上后缀。
func withAMR(random, amr string) string {
	if amr == "" {
		return random
	}
	return random + opaqueAMRSeparator + strings.ReplaceAll(amr, " ", opaqueAMRSeparator)
}

// amrOf 从授权码或 refresh 的值里取回 amr (空格分隔); 没有后缀、或后缀不合法时为空。
// 只在值的哈希已经对上存储里的记录之后调。
func amrOf(opaque string) string {
	_, suffix, ok := strings.Cut(opaque, opaqueAMRSeparator)
	if !ok {
		return ""
	}
	joined, err := JoinAMR(strings.Split(suffix, opaqueAMRSeparator))
	if err != nil {
		return ""
	}
	return joined
}

// amr 的限制: 拼起来至多 255 字节, 每个值至多 maxAMRValueBytes 字节。
const (
	maxAMRValues     = 8
	maxAMRValueBytes = 32
	maxAMRBytes      = 255
)

// ErrBadAMR 应用给的 amr 不合法: 多于 8 个、有空值或重复、单个超过 32 字节、含字母数字与 -._ 之外的字符。
var ErrBadAMR = errors.New("amr 不合法 (至多 8 个互不相同的值, 每个 1–32 字节, 只含字母、数字与 -._)")

// JoinAMR 校验 amr 并拼成存储的形式 (空格分隔, 与 scope 同一种写法)。空 → 空串。
func JoinAMR(values []string) (string, error) {
	if len(values) > maxAMRValues {
		return "", fmt.Errorf("%w: %d 个", ErrBadAMR, len(values))
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if v == "" || len(v) > maxAMRValueBytes || !amrToken(v) || seen[v] {
			return "", ErrBadAMR
		}
		seen[v] = true
	}
	joined := strings.Join(values, " ")
	if len(joined) > maxAMRBytes {
		return "", ErrBadAMR
	}
	return joined, nil
}

// amrToken 只含 ASCII 字母、数字与 -._ (RFC 8176 注册的值都在其中; 不含空格, 拼起来再拆不会变)。
func amrToken(v string) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '.' || b == '_') {
			return false
		}
	}
	return true
}
