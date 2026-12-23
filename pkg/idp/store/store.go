// Package store 应用要为协议状态实现的存储, 合在一起: 授权记录与 pairwise 映射 (op)、
// 同意记录 (consent)。
//
// 各接口定义在用它的包里 (op.GrantRecords、op.PairwiseSubStore、consent.Store), 本包只把它们
// 合成一个 (Records), 另给一份内存实现 (NewMemory) 与逐个方法的契约测试 (storetest)。
// 接口只管存取, 每个方法一条语句或一个事务; 授权码只能用一次、重放作废整组、过期无效这些判定在 op 里,
// 不随存储实现变。
//
// 账号 (account.Store) 与公钥登记簿 (keys.KeyRegistry) 不在其中: 前者是应用自己的用户模型,
// 后者只有部分公钥来源要用。
package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// Records 协议状态的全部存储。实现方要跑通 storetest.Run (用自己形状的用户编号) 与 op/optest.Run;
// 两套契约测的是每个方法的读写与判定合起来的语义, 不覆盖实现自己的边界 (例如数据库的事务隔离、
// 主从延迟、列宽), 那部分由实现方自己的测试负责。
type Records interface {
	op.GrantRecords
	op.PairwiseSubStore
	consent.Store
}

// UserGrantEraser 按用户清掉协议状态 (注销时; 内置 Engine 的 DeleteAccount 用): 这个用户的全部授权码、refresh、
// 同意记录 (含已撤销的) 与 pairwise 映射。不在 Records 里: 不开注销的实现不必有它。
// 幂等 (没有行时返回 nil); 实现跑一遍 storetest.RunUserGrantEraser。
//
// 同意记录平时只写撤销时刻、不删行, 注销是唯一的例外。已签出的 access token 不在存储里, 在有效期内仍能被离线验过。
type UserGrantEraser interface {
	EraseUserGrants(ctx context.Context, userID account.UserID) error
}

// errEmptyUserID 用户编号为空: 不能变成「删掉所有编号为空的行」。
var errEmptyUserID = errors.New("用户编号为空")

// Memory Records 的内存实现: 进程内、不持久化, 重启即丢。给测试与示例用。
// 另实现 UserGrantEraser 与 account.StableKeyTombstones。
type Memory struct {
	*op.MemoryRecords
	*consent.MemoryStore

	mu         sync.Mutex
	tombstones map[string]time.Time
}

func NewMemory() *Memory {
	return &Memory{MemoryRecords: op.NewMemoryRecords(), MemoryStore: consent.NewMemoryStore(), tombstones: map[string]time.Time{}}
}

var (
	_ Records                     = (*Memory)(nil)
	_ UserGrantEraser             = (*Memory)(nil)
	_ account.StableKeyTombstones = (*Memory)(nil)
)

// EraseUserGrants 见 UserGrantEraser。
func (m *Memory) EraseUserGrants(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errEmptyUserID
	}
	if err := m.MemoryRecords.DeleteUserRecords(ctx, userID); err != nil {
		return err
	}
	return m.MemoryStore.DeleteUserConsents(ctx, userID)
}

// BuryStableKey 见 account.StableKeyTombstones; 已有的不改时刻。
func (m *Memory) BuryStableKey(_ context.Context, digest string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tombstones[digest]; !ok {
		m.tombstones[digest] = at
	}
	return nil
}

// StableKeyBuried 见 account.StableKeyTombstones。
func (m *Memory) StableKeyBuried(_ context.Context, digest string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.tombstones[digest]
	return ok, nil
}
