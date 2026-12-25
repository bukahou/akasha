package op

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// MemoryRecords GrantRecords 与 PairwiseSubStore 的内存实现: 进程内、不持久化。
// 给库自己的测试与示例用; 应用一般经 store.NewMemory 拿 (它把这个与同意记录的内存实现合在一起)。
//
// 只管存取, 判定在 Grants 里。每个方法对应 akasha 外壳数据库实现 (storage.GrantStore) 的一条语句或一个事务,
// 两者跑同一组契约测试 (store/storetest 测存储本身, optest 测判定与存储合起来);
// 改其中一边时两边一起改, 契约测试会指出哪里不一致。
type MemoryRecords struct {
	mu        sync.Mutex
	codes     map[string]*AuthCode     // 键: code_hash
	refreshes map[string]*RefreshToken // 键: token_hash
	accesses  map[string]*AccessToken  // 键: 一起签出的那一张 refresh 的 token_hash (见 memaccess.go)
	subs      map[pairwiseKey]account.UserID
	nextID    int64
}

type pairwiseKey struct{ clientID, sub string }

// errDuplicateKey 同一哈希登记第二次 (对应数据库的唯一索引冲突)。
var errDuplicateKey = errors.New("同一哈希已登记过")

func NewMemoryRecords() *MemoryRecords {
	return &MemoryRecords{
		codes:     map[string]*AuthCode{},
		refreshes: map[string]*RefreshToken{},
		accesses:  map[string]*AccessToken{},
		subs:      map[pairwiseKey]account.UserID{},
	}
}

var (
	_ GrantRecords     = (*MemoryRecords)(nil)
	_ PairwiseSubStore = (*MemoryRecords)(nil)
)

func (m *MemoryRecords) InsertCode(_ context.Context, ac *AuthCode) error {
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
func (m *MemoryRecords) FindCode(_ context.Context, codeHash string) (*AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[codeHash]
	if !ok {
		return nil, nil
	}
	out := *ac
	return &out, nil
}

// ExchangeCode 对应一个事务: UPDATE ... SET consumed = 1 WHERE code_hash = ? AND consumed = 0 AND expires_at > ?,
// 命中了再 INSERT next。整个动作在锁里做完, 所以并发时恰好一个得到 true, 别人看不到只做了一半的样子。
func (m *MemoryRecords) ExchangeCode(_ context.Context, codeHash string, now time.Time, next *RefreshToken) (bool, error) {
	return m.exchangeCode(codeHash, now, next, nil)
}

// exchangeCode access 非 nil 时在同一把锁里一起登记。
func (m *MemoryRecords) exchangeCode(codeHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[codeHash]
	if !ok || ac.Consumed || !ac.ExpiresAt.After(now) {
		return false, nil
	}
	if err := m.insertIssued(next, access); err != nil {
		return false, err
	}
	ac.Consumed = true
	return true, nil
}

// insertRefresh 登记一张 refresh (nil = 没有要登记的)。调用方已持锁; 出错时什么都没写。
func (m *MemoryRecords) insertRefresh(rt *RefreshToken) error {
	if rt == nil {
		return nil
	}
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
func (m *MemoryRecords) FindRefresh(_ context.Context, tokenHash string) (*RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[tokenHash]
	if !ok {
		return nil, nil
	}
	out := *rt
	return &out, nil
}

// RotateRefresh 对应一个事务: UPDATE ... SET revoked = 1, replaced_at = ? WHERE token_hash = ? AND revoked = 0
// AND expires_at > ?, 命中了再 INSERT next。
func (m *MemoryRecords) RotateRefresh(_ context.Context, oldHash string, now time.Time, next *RefreshToken) (bool, error) {
	return m.rotateRefresh(oldHash, now, next, nil)
}

// rotateRefresh access 非 nil 时在同一把锁里一起登记。
func (m *MemoryRecords) rotateRefresh(oldHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[oldHash]
	if !ok || rt.Revoked || !rt.ExpiresAt.After(now) {
		return false, nil
	}
	if err := m.insertIssued(next, access); err != nil {
		return false, err
	}
	at := now.Truncate(time.Second)
	rt.Revoked, rt.ReplacedAt = true, &at
	return true, nil
}

// RevokeFamily 对应 UPDATE ... SET revoked = 1 WHERE family_id = ? AND revoked = 0; 空组号什么都不做。
func (m *MemoryRecords) RevokeFamily(_ context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, rt := range m.refreshes {
		if rt.FamilyID != familyID {
			continue
		}
		m.endAccessToken(rt)
		if !rt.Revoked {
			rt.Revoked = true
			n++
		}
	}
	return n, nil
}

// ExpireFamily 对应 UPDATE ... SET expires_at = ? WHERE revoked = 0 AND expires_at > ? AND family_id = ?;
// 空组号什么都不做。
func (m *MemoryRecords) ExpireFamily(_ context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, rt := range m.refreshes {
		if rt.FamilyID == familyID {
			n += m.expire(rt, at)
		}
	}
	return n, nil
}

// ExpireRefresh 对应 UPDATE ... SET expires_at = ? WHERE revoked = 0 AND expires_at > ? AND token_hash = ?。
func (m *MemoryRecords) ExpireRefresh(_ context.Context, tokenHash string, at time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refreshes[tokenHash]
	if !ok {
		return 0, nil
	}
	return m.expire(rt, at), nil
}

// ExpireGrant 见 GrantRecords。
func (m *MemoryRecords) ExpireGrant(_ context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error) {
	return m.expireGrants(now, func(user account.UserID, client, res string) bool {
		return user == userID && client == clientID && res == resource
	}), nil
}

// expireGrants which 说的那些授权在 now 过期, 返回 refresh 的条数; 对应两条 UPDATE ... SET expires_at = ? (未兑换的授权码与 refresh)。
func (m *MemoryRecords) expireGrants(now time.Time, which func(user account.UserID, client, resource string) bool) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := now.Truncate(time.Second)
	for _, ac := range m.codes {
		if which(ac.UserID, ac.ClientID, ac.Resource) && !ac.Consumed && ac.ExpiresAt.After(at) {
			ac.ExpiresAt = at
		}
	}
	var n int64
	for _, rt := range m.refreshes {
		if which(rt.UserID, rt.ClientID, rt.Resource) {
			n += m.expire(rt, at)
		}
	}
	return n
}

// PurgeExpired 对应三条 DELETE (refresh 按有没有链的起点分两条)。
func (m *MemoryRecords) PurgeExpired(_ context.Context, before PurgeCutoffs) (codes, refreshes int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, ac := range m.codes {
		if ac.ExpiresAt.Before(before.CodesExpired) {
			delete(m.codes, k)
			codes++
		}
	}
	for k, rt := range m.refreshes {
		old := rt.ExpiresAt.Before(before.UndatedRefreshesExpired)
		if rt.FamilyStartedAt != nil {
			old = rt.FamilyStartedAt.Before(before.RefreshFamiliesStarted)
		}
		if old {
			delete(m.refreshes, k)
			delete(m.accesses, k)
			refreshes++
		}
	}
	return codes, refreshes, nil
}

func (m *MemoryRecords) RecordPairwiseSub(_ context.Context, clientID, sub string, userID account.UserID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs[pairwiseKey{clientID, sub}] = userID
	return nil
}

func (m *MemoryRecords) LookupPairwiseSub(_ context.Context, clientID, sub string) (account.UserID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.subs[pairwiseKey{clientID, sub}], nil
}

// DeleteUserRecords 删掉这个用户的全部授权码、refresh 与 pairwise 映射 (注销时; 见 store.UserGrantEraser)。
func (m *MemoryRecords) DeleteUserRecords(_ context.Context, userID account.UserID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, ac := range m.codes {
		if ac.UserID == userID {
			delete(m.codes, k)
		}
	}
	for k, rt := range m.refreshes {
		if rt.UserID == userID {
			delete(m.refreshes, k)
			delete(m.accesses, k)
		}
	}
	for k, u := range m.subs {
		if u == userID {
			delete(m.subs, k)
		}
	}
	return nil
}
