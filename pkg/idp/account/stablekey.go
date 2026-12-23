package account

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// # 稳定键的冲突
//
// 经上游建的账号, 稳定键 (InternalID) 由建号时的上游身份派生 (DeriveInternalID)。派生值已属于另一个用户时
// (存储里的上游身份被应用改到了别的账号上, 或应用给别的账号写了同样的值), 存储的唯一约束挡住, 返回
// ErrInternalIDTaken, 改用随机值建号。代价: 用随机值建的账号, 删库重建之后不能再按上游身份自动认回。
//
// 原账号的行删掉之后, 同一个上游身份再来登录会算出相同的稳定键, 对每个客户端的 sub 也相同: 库不记住删掉的账号。

// ErrInternalIDTaken 建号时稳定键已属于另一个用户 (存储的唯一约束挡住了; 与撞上游身份的错误分开)。
// 存储的 CreateUserWithIdentity 撞稳定键时返回它 (可以包一层; Service 按 errors.Is 认)。
var ErrInternalIDTaken = errors.New("内部稳定标识已属于另一个用户")

// randomInternalIDBytes 随机稳定键的字节数。
const randomInternalIDBytes = 32

// NewRandomInternalID 不由任何值派生的稳定键: 32 字节随机数的十六进制。经上游建号而派生值已被占用
// 时用它; 不经上游建、又要经 Engine 签发的账号 (应用自己给 InternalID) 也可以用它。
func NewRandomInternalID() (string, error) {
	b := make([]byte, randomInternalIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("读随机数: %w", err)
	}
	return hex.EncodeToString(b), nil
}
