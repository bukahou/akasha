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
	GrantRecords
	PairwiseSubStore
}

// memGrantStore GrantRecords 与 PairwiseSubStore 的内存实现, 只给测试用。
//
// 只管存取, 判定在 Grants 里。每个方法对应数据库实现 (akasha 外壳的 storage.GrantStore)
// 的一条语句, 两者跑同一组契约测试 (optest 包); 改其中一边时两边一起改,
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
	_ GrantRecords     = (*memGrantStore)(nil)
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

// FindCode 返回副本: 调用方改它不影响存着的那条。
func (m *memGrantStore) FindCode(_ context.Context, codeHash string) (*AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[codeHash]
	if !ok {
		return nil, nil
	}
	out := *ac
	return &out, nil
}

// ConsumeCodeIfFresh 对应 UPDATE ... WHERE code_hash = ? AND consumed = 0 AND expires_at > ?。
// 持锁判断并标记, 所以并发时恰好一个得到 true。
func (m *memGrantStore) ConsumeCodeIfFresh(_ context.Context, codeHash string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[codeHash]
	if !ok || ac.Consumed || !ac.ExpiresAt.After(now) {
		return false, nil
	}
	ac.Consumed = true
	return true, nil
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

// FindRefresh 返回副本, 同 FindCode。
func (m *memGrantStore) FindRefresh(_ context.Context, tokenHash string) (*RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[tokenHash]
	if !ok {
		return nil, nil
	}
	out := *rt
	return &out, nil
}

// RevokeRefreshIfActive 对应 UPDATE ... WHERE token_hash = ? AND revoked = 0 AND expires_at > ?。
func (m *memGrantStore) RevokeRefreshIfActive(_ context.Context, tokenHash string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[tokenHash]
	if !ok || rt.Revoked || !rt.ExpiresAt.After(now) {
		return false, nil
	}
	rt.Revoked = true
	return true, nil
}

// RevokeFamily 对应 UPDATE ... SET revoked = 1 WHERE family_id = ? AND revoked = 0; 空组号什么都不做。
func (m *memGrantStore) RevokeFamily(_ context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, rt := range m.refreshes {
		if rt.FamilyID == familyID && !rt.Revoked {
			rt.Revoked = true
			n++
		}
	}
	return n, nil
}

// ExpireFamily 对应 UPDATE ... SET expires_at = ? WHERE revoked = 0 AND expires_at > ? AND family_id = ?;
// 空组号什么都不做。
func (m *memGrantStore) ExpireFamily(_ context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, rt := range m.refreshes {
		if rt.FamilyID == familyID && !rt.Revoked && rt.ExpiresAt.After(at) {
			rt.ExpiresAt = at
			n++
		}
	}
	return n, nil
}

// ExpireRefresh 对应 UPDATE ... SET expires_at = ? WHERE revoked = 0 AND expires_at > ? AND token_hash = ?。
func (m *memGrantStore) ExpireRefresh(_ context.Context, tokenHash string, at time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[tokenHash]
	if !ok || rt.Revoked || !rt.ExpiresAt.After(at) {
		return 0, nil
	}
	rt.ExpiresAt = at
	return 1, nil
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

// PurgeExpired 对应两条 DELETE ... WHERE expires_at < ?。
func (m *memGrantStore) PurgeExpired(_ context.Context, codesBefore, refreshesBefore time.Time) (codes, refreshes int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, ac := range m.codes {
		if ac.ExpiresAt.Before(codesBefore) {
			delete(m.codes, k)
			codes++
		}
	}
	for k, rt := range m.refreshes {
		if rt.ExpiresAt.Before(refreshesBefore) {
			delete(m.refreshes, k)
			refreshes++
		}
	}
	return codes, refreshes, nil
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
