package op

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// grantStoreUnderTest 流程测试要的存储能力 = 两个存储接口之和。
type grantStoreUnderTest interface {
	GrantStore
	PairwiseSubStore
}

// memGrantStore GrantStore 与 PairwiseSubStore 的内存实现, 只给测试用。
//
// 语义以数据库实现 (akasha 外壳的 storage.GrantStore) 为准, 两者跑同一组契约测试 (optest 包)。
// 这里的每个判断都对应数据库实现里的一步, 改其中一边时两边一起改,
// 契约测试会指出哪里不一致。
type memGrantStore struct {
	mu        sync.Mutex
	codes     map[string]*AuthCode     // 键: code_hash
	refreshes map[string]*RefreshToken // 键: token_hash
	subs      map[pairwiseKey]int64
	nextID    int64
}

type pairwiseKey struct{ clientID, sub string }

// errDuplicateKey 对应数据库唯一索引冲突。
var errDuplicateKey = errors.New("唯一键冲突")

func newMemGrantStore() *memGrantStore {
	return &memGrantStore{
		codes:     map[string]*AuthCode{},
		refreshes: map[string]*RefreshToken{},
		subs:      map[pairwiseKey]int64{},
	}
}

var (
	_ GrantStore       = (*memGrantStore)(nil)
	_ PairwiseSubStore = (*memGrantStore)(nil)
)

func (m *memGrantStore) InsertCode(_ context.Context, ac *AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.codes[ac.CodeHash]; exists { // uk_code_hash
		return errDuplicateKey
	}
	m.nextID++
	ac.ID = m.nextID
	stored := *ac
	m.codes[ac.CodeHash] = &stored
	return nil
}

// ConsumeCode 与数据库实现 (storage.GrantStore) 同序: 查不到 → 已消费 (重放) → 已过期 → 核对 → 消费。
// 整个过程持锁, 所以并发时恰好一个成功。
func (m *memGrantStore) ConsumeCode(_ context.Context, code string, verify func(*AuthCode) error) (*AuthCode, error) {
	hash := HashOpaque(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[hash]
	if !ok {
		return nil, ErrCodeInvalid
	}
	if ac.Consumed {
		m.revokeFamilyLocked(hash)
		return nil, ErrCodeReplayed
	}
	if !ac.ExpiresAt.After(time.Now()) {
		return nil, ErrCodeInvalid
	}
	snapshot := *ac
	if err := verify(&snapshot); err != nil {
		return nil, err
	}
	ac.Consumed = true
	out := *ac
	return &out, nil
}

func (m *memGrantStore) InsertRefresh(_ context.Context, rt *RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.refreshes[rt.TokenHash]; exists { // uk_token_hash
		return errDuplicateKey
	}
	m.nextID++
	rt.ID = m.nextID
	stored := *rt
	m.refreshes[rt.TokenHash] = &stored
	return nil
}

// ConsumeRefresh 与 ConsumeCode 同序, 见上。
func (m *memGrantStore) ConsumeRefresh(_ context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, error) {
	hash := HashOpaque(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[hash]
	if !ok {
		return nil, ErrRefreshInvalid
	}
	if rt.Revoked {
		m.revokeFamilyLocked(rt.FamilyID)
		return nil, ErrRefreshReplayed
	}
	if !rt.ExpiresAt.After(time.Now()) {
		return nil, ErrRefreshInvalid
	}
	snapshot := *rt
	if err := verify(&snapshot); err != nil {
		return nil, err
	}
	rt.Revoked = true
	out := *rt
	return &out, nil
}

// revokeFamilyLocked 对应 RevokeFamily: 空 family_id 什么都不做。调用方持有 m.mu。
func (m *memGrantStore) revokeFamilyLocked(familyID string) {
	if familyID == "" {
		return
	}
	for _, rt := range m.refreshes {
		if rt.FamilyID == familyID {
			rt.Revoked = true
		}
	}
}

// ExpireGrant 对应 storage.GrantStore.ExpireGrant。
func (m *memGrantStore) ExpireGrant(_ context.Context, userID int64, clientID, resource string, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := now.Truncate(time.Second)
	var n int64
	for _, rt := range m.refreshes {
		if rt.UserID == userID && rt.ClientID == clientID && rt.Resource == resource && !rt.Revoked && rt.ExpiresAt.After(at) {
			rt.ExpiresAt = at
			n++
		}
	}
	for _, ac := range m.codes {
		if ac.UserID == userID && ac.ClientID == clientID && ac.Resource == resource && !ac.Consumed && ac.ExpiresAt.After(at) {
			ac.ExpiresAt = at
		}
	}
	return n, nil
}

// RevokeRefreshFamily 对应 storage.GrantStore.RevokeRefreshFamily。
func (m *memGrantStore) RevokeRefreshFamily(_ context.Context, token string, verify func(*RefreshToken) error, now time.Time) (*RefreshToken, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[HashOpaque(token)]
	if !ok {
		return nil, 0, ErrRefreshInvalid
	}
	snapshot := *rt
	if err := verify(&snapshot); err != nil {
		return nil, 0, err
	}
	at := now.Truncate(time.Second)
	var n int64
	for _, other := range m.refreshes {
		same := other.FamilyID == rt.FamilyID
		if rt.FamilyID == "" {
			same = other.TokenHash == rt.TokenHash
		}
		if same && !other.Revoked && other.ExpiresAt.After(at) {
			other.ExpiresAt = at
			n++
		}
	}
	return &snapshot, n, nil
}

func (m *memGrantStore) RecordPairwiseSub(_ context.Context, clientID, sub string, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := pairwiseKey{clientID, sub}
	if _, exists := m.subs[key]; !exists { // uk_client_sub + INSERT IGNORE
		m.subs[key] = userID
	}
	return nil
}

func (m *memGrantStore) LookupPairwiseSub(_ context.Context, clientID, sub string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.subs[pairwiseKey{clientID, sub}], nil
}

// memUsers UserReader 的内存实现。
type memUsers struct {
	mu     sync.Mutex
	byID   map[int64]*account.User
	nextID int64
}

var _ UserReader = (*memUsers)(nil)

func newMemUsers() *memUsers {
	return &memUsers{byID: map[int64]*account.User{}}
}

// add 登记一个用户并分配表内主键, 返回带主键的副本。
func (m *memUsers) add(u account.User) account.User {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	u.ID = m.nextID
	stored := u
	m.byID[u.ID] = &stored
	return u
}

func (m *memUsers) setStatus(id int64, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byID[id].Status = status
}

func (m *memUsers) GetUserByID(_ context.Context, id int64) (*account.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byID[id]
	if !ok {
		return nil, nil
	}
	out := *u
	return &out, nil
}
