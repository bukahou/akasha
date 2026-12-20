// Package passwordhash 口令的哈希与校验: 唯一的校验调用点、认不出的哈希按口令不对处理并做满工作量、
// 存量哈希的工作量补齐。
//
// 三条性质各由不同机制保证, 互不替代:
//
//  1. 唯一调用点, 且支配所有与凭据相关的返回 —— 由门面的编排保证;
//  2. 错误在调用点坍缩成 bool —— 由 Verify 的签名保证;
//  3. 每条路径都真的做了工作 —— 由耗时的绝对下界测试保证。假哈希若是非法串,
//     调用点照样被到达、照样支配所有返回, 比对却会在几十纳秒内报错返回, 1 看不出这一点。
package passwordhash

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync/atomic"

	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidCost 目标 cost 不在 bcrypt 支持的范围内。
var ErrInvalidCost = errors.New("bcrypt cost 不在支持的范围内")

// Verifier 口令校验的唯一实现。
type Verifier struct {
	cost int
	// dummyHash 「用户不存在」「账号没有口令」「存的哈希认不出」时代为比对的哈希, 与目标 cost 相同。
	// 明文取自 crypto/rand、构造完即丢弃。
	dummyHash string
	// padSink 承接补跑的结果, 防止补跑被编译器当成无副作用的代码消掉 (并发调用, 所以是原子的)。
	padSink atomic.Bool
}

// NewVerifier 构造校验器: 假哈希与目标 cost 同源于这一次构造, 「假哈希的 cost 与目标不一致」构造不出来。
func NewVerifier(cost int) (*Verifier, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("%w: %d", ErrInvalidCost, cost)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("生成假哈希的明文失败: %w", err)
	}
	// base64 之后 43 字节, 在 bcrypt 的 72 字节以内
	h, err := bcrypt.GenerateFromPassword([]byte(base64.RawStdEncoding.EncodeToString(secret)), cost)
	if err != nil {
		return nil, fmt.Errorf("生成假哈希失败: %w", err)
	}
	return &Verifier{cost: cost, dummyHash: string(h)}, nil
}

// Cost 目标 cost。
func (v *Verifier) Cost() int { return v.cost }

// Verify 校验口令。
//
// 认不出的哈希 (用户不存在时调用方传空串、账号没有口令、存的值已损坏或是占位串) 一律换成假哈希比对,
// 做满等量工作, 且结果【一定】是不通过: 判据是「这是不是一个合法的哈希」, 不是调用方的某个参数
// —— 参数会被忘记传, 哈希自己不会说谎。
func (v *Verifier) Verify(storedHash, plain string) bool {
	hash, substituted := storedHash, false
	if _, ok := bcryptCost(hash); !ok {
		hash, substituted = v.dummyHash, true
	}

	ok := compareBcrypt(hash, []byte(plain))

	// 工作量补齐: 补跑用这一行自己的哈希, 即直接重复被防护路径的计算, 不另造一份摹本
	if extra := bcryptPadRounds(hash, v.cost); extra > 0 {
		acc := ok
		for range extra {
			acc = acc != compareBcrypt(hash, []byte(plain))
		}
		v.padSink.Store(acc)
	}

	// 发生过代换就绝不放行: 「拿假哈希的明文当口令登进不存在的用户名」这个状态由此表达不出来,
	// 而不只是难以触发 (明文随机只是纵深防御)
	if substituted {
		return false
	}
	return ok
}
