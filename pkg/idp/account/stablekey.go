package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// # 稳定键的冲突与墓碑
//
// 经上游建的账号, 稳定键 (InternalID) 由建号时的上游身份派生 (DeriveInternalID)。有两种情况再派生一次会撞上
// 一个已经用过的值:
//   - 那个上游身份从原账号解绑之后又来登录 (另建账号): 原账号还在, 存储的唯一约束挡得住
//   - 原账号注销之后又来登录: 原账号的行已经删了, 唯一约束挡不住 —— 新账号会算出与已注销账号相同的 sub,
//     下游里属于已注销账号的数据就连到了新账号上
//
// 所以注销时把稳定键记进墓碑 (只存摘要); 经上游建号时, 派生值在墓碑里、或撞上已有用户 (存储返回
// ErrInternalIDTaken) 就改用随机值。代价: 改用随机值建的账号, 删库重建之后不能再按上游身份自动认回。
//
// 墓碑只增不删: 删掉一条, 同一个上游身份再来登录就又能算出已注销账号的 sub。

// ErrInternalIDTaken 建号时稳定键已属于另一个用户 (存储的唯一约束挡住了; 与撞上游身份的错误分开)。
// 存储的 CreateUserWithIdentity 撞稳定键时返回它 (可以包一层; Service 按 errors.Is 认)。
var ErrInternalIDTaken = errors.New("内部稳定标识已属于另一个用户")

// StableKeyTombstones 已注销账号的稳定键 (存的是 StableKeyDigest 的结果, 不是稳定键本身)。
// 实现跑一遍 store/storetest.RunTombstones。
type StableKeyTombstones interface {
	// BuryStableKey 记下一个摘要 (注销时); 已经记过时什么都不做、不报错。
	BuryStableKey(ctx context.Context, digest string, at time.Time) error
	// StableKeyBuried 这个摘要在不在墓碑里。
	StableKeyBuried(ctx context.Context, digest string) (bool, error)
}

// stableKeyDigestInfo 摘要的用途前缀 (与别处对同一个值算的哈希分开)。
const stableKeyDigestInfo = "idp-stable-key-tombstone-v1\x00"

// StableKeyDigest 稳定键进墓碑的形式: SHA-256 (带用途前缀) 的十六进制, 64 个字符。墓碑里不存稳定键本身:
// 有了稳定键与 Secret 就能算出它在每个客户端的 sub。
func StableKeyDigest(internalID string) string {
	sum := sha256.Sum256([]byte(stableKeyDigestInfo + internalID))
	return hex.EncodeToString(sum[:])
}

// randomInternalIDBytes 随机稳定键的字节数。
const randomInternalIDBytes = 32

// NewRandomInternalID 不由任何值派生的稳定键: 32 字节随机数的十六进制。经上游建号而派生值不能用 (在墓碑里、已被占用)
// 时用它; 不经上游建、又要经 Engine 签发的账号 (应用自己给 InternalID) 也可以用它。
func NewRandomInternalID() (string, error) {
	b := make([]byte, randomInternalIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("读随机数: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// WithTombstones 经上游建号时查墓碑 (见上方说明); 不给 = 不查 (注销不经本库的部署)。
func WithTombstones(t StableKeyTombstones) ServiceOption {
	return func(s *Service) { s.tombstones = t }
}

// stableKeyFor 新账号的稳定键: 派生值不在墓碑里就用它 (random = false), 否则随机值。
func (s *Service) stableKeyFor(ctx context.Context, id UpstreamIdentity) (key string, random bool, err error) {
	derived := DeriveInternalID(id.Provider, id.Subject)
	if s.tombstones == nil {
		return derived, false, nil
	}
	buried, err := s.tombstones.StableKeyBuried(ctx, StableKeyDigest(derived))
	if err != nil {
		return "", false, fmt.Errorf("查稳定键的墓碑: %w", err)
	}
	if !buried {
		return derived, false, nil
	}
	s.log().InfoContext(ctx, "派生的稳定键属于已注销的账号, 改用随机值建号", "event", eventStableKeyRandomized,
		"provider", id.Provider, "reason", "tombstone")
	key, err = NewRandomInternalID()
	return key, true, err
}
