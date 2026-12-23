package account

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// MaxUsernameLength 库起的用户名最长多少个字 (都是 ASCII)。
const MaxUsernameLength = 64

const (
	// usernameBaseLength 基名 (不含后缀) 的上限
	usernameBaseLength = 32
	// anonymousSuffix 上游没给邮箱与名字时, 基名是「身份键 + 它」
	anonymousSuffix = "_user"
)

// usernameSuffixDigits 基名被占时依次试的随机后缀位数。逐次加长: 同一个基名的人再多 (没有邮箱、名字清洗之后是空的
// 上游, 所有人的基名都一样), 长的那几档也几乎不会再撞。最长 32 + 1 + 10 个字, 不超过 MaxUsernameLength。
var usernameSuffixDigits = []int{4, 6, 8, 10}

var errUsernameExhausted = errors.New("用户名生成冲突次数过多, 请重试登录")

// NoUsername 给不用用户名的应用: 当 Policy.Username 用, 新账号的用户名一律为空 (账号存储要让多个空用户名
// 不撞唯一约束)。
func NoUsername(context.Context, UpstreamIdentity, func(string) (bool, error)) (string, error) {
	return "", nil
}

// GenerateUsername 库的起名规则 (Policy.Username 的形状): 邮箱前缀, 没有邮箱用名字, 都没有用身份键加 _user; 只留
// 字母、数字、- 与 _; 被占了就加随机数字后缀, 逐次加长。
//
// 随机而非递增: 递增的后缀猜得出别的账号, 并发时也会抢同一个。
//
// 邮箱与名字都没有、又是因为这次没取全资料时返回 ErrProfileUnavailable: 用户名只在建号时起一次, 之后不再变,
// 不能为了一次没取到就一直叫「身份键_user」。
func GenerateUsername(_ context.Context, id UpstreamIdentity, taken func(username string) (bool, error)) (string, error) {
	base, named := usernameBase(id)
	if !named && id.ProfileIncomplete {
		return "", ErrProfileUnavailable
	}
	if isTaken, err := taken(base); err != nil {
		return "", err
	} else if !isTaken {
		return base, nil
	}
	for _, digits := range usernameSuffixDigits {
		suffix, err := randomDigits(digits)
		if err != nil {
			return "", err
		}
		candidate := base + "_" + suffix
		if isTaken, err := taken(candidate); err != nil {
			return "", err
		} else if !isTaken {
			return candidate, nil
		}
	}
	return "", errUsernameExhausted
}

// usernameBase 清洗、限长之后的基名; 不会是空串。named = 取自邮箱或名字 (否则是身份键加 _user)。
func usernameBase(id UpstreamIdentity) (base string, named bool) {
	raw := id.Name
	if id.Email != "" {
		raw, _, _ = strings.Cut(id.Email, "@")
	}
	if base := sanitizeUsername(raw); base != "" {
		return base, true
	}
	// 身份键可以是网址: 同样清洗, 并给后缀留出位置
	key := sanitizeUsername(id.Provider)
	key = key[:min(len(key), usernameBaseLength-len(anonymousSuffix))]
	return strings.TrimPrefix(key+anonymousSuffix, "_"), false
}

// randomDigits n 位随机数字 (不足的前面补 0)。
func randomDigits(n int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", n, v), nil
}

var usernameCleaner = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

func sanitizeUsername(raw string) string {
	cleaned := usernameCleaner.ReplaceAllString(raw, "")
	return cleaned[:min(len(cleaned), usernameBaseLength)]
}
