package passwordhash

import (
	"regexp"
	"strconv"

	"golang.org/x/crypto/bcrypt"
)

// bcryptCostPattern 从 bcrypt 哈希的前缀取 cost, 形如 $2a$10$… (版本号 2、2a、2b、2y)。
var bcryptCostPattern = regexp.MustCompile(`^\$2[aby]?\$(\d{2})\$`)

// bcryptCost 解析一个 bcrypt 哈希的 cost; 不是 bcrypt 哈希时 ok 为 false。
//
// cost 编码在哈希串自身里, 所以一次校验的耗时由存的那一行决定, 与配置无关。
func bcryptCost(hash string) (int, bool) {
	m := bcryptCostPattern.FindStringSubmatch(hash)
	if m == nil {
		return 0, false
	}
	c, err := strconv.Atoi(m[1])
	if err != nil || c < bcrypt.MinCost || c > bcrypt.MaxCost {
		return 0, false
	}
	return c, true
}

// bcryptPadRounds 存量 cost 低于目标 cost 时, 要补跑几次同一行的比对, 才让总工作量等于目标 cost 的一次。
//
// bcrypt 的 cost 是指数的 (cost N = 2^N 轮), 补跑 2^(目标 − 存量) − 1 次后总工作量 = 2^目标,
// 与这一行存的 cost 无关 —— 否则「校验得快」就标出了还没升级的老账号 (而它们只在登录成功时才升级,
// 休眠账号永远停在快的那一档)。存量 cost 高于目标时补不了, 所以目标 cost 只增不减。
func bcryptPadRounds(hash string, target int) int {
	c, ok := bcryptCost(hash)
	if !ok || c >= target {
		return 0
	}
	return (1 << uint(target-c)) - 1
}

// compareBcrypt 比对一次, 错误在这里坍缩成 bool: 「哈希太短」「口令不对」等不同的错误
// 一旦传出去, 调用方的分支会把它们映射成不同的回答。
func compareBcrypt(hash string, plain []byte) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), plain) == nil
}
