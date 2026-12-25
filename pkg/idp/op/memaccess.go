package op

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// MemoryRecords 里与随机串访问令牌有关的部分 (见 AccessTokenRecords)。没有登记访问令牌的 refresh (签 JWT 的) 不受影响。

var _ AccessTokenRecords = (*MemoryRecords)(nil)

// ExchangeCodeWithAccess 见 AccessTokenRecords。
func (m *MemoryRecords) ExchangeCodeWithAccess(_ context.Context, codeHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	return m.exchangeCode(codeHash, now, next, access)
}

// RotateRefreshWithAccess 见 AccessTokenRecords。
func (m *MemoryRecords) RotateRefreshWithAccess(_ context.Context, oldHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	return m.rotateRefresh(oldHash, now, next, access)
}

// insertIssued 登记一张 refresh 与一起签出的访问令牌 (nil = 没有)。调用方已持锁; 出错时什么都没写。
func (m *MemoryRecords) insertIssued(next *RefreshToken, access *AccessToken) error {
	if access != nil {
		for _, a := range m.accesses {
			if a.TokenHash == access.TokenHash { // 访问令牌的唯一索引
				return errDuplicateKey
			}
		}
	}
	if err := m.insertRefresh(next); err != nil {
		return err
	}
	if access != nil && next != nil {
		stored := *access
		m.accesses[next.TokenHash] = &stored
	}
	return nil
}

// endAccessToken 作废与 rt 一起签出的访问令牌 (不论 rt 自己换掉没有)。调用方已持锁。
func (m *MemoryRecords) endAccessToken(rt *RefreshToken) {
	if a, ok := m.accesses[rt.TokenHash]; ok {
		a.ExpiresAt = EndedAt
	}
}

// expire 让 rt 在 at 过期 (还有效才动), 它的访问令牌一起作废; 返回动了几张 refresh (0 或 1)。调用方已持锁。
func (m *MemoryRecords) expire(rt *RefreshToken, at time.Time) int64 {
	m.endAccessToken(rt)
	if rt.Revoked || !rt.ExpiresAt.After(at) {
		return 0
	}
	rt.ExpiresAt = at
	return 1
}

// FindAccessToken 见 AccessTokenRecords。
func (m *MemoryRecords) FindAccessToken(_ context.Context, tokenHash string) (*IssuedAccessToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for refreshHash, a := range m.accesses {
		if a.TokenHash == tokenHash {
			return &IssuedAccessToken{AccessToken: *a, Refresh: *m.refreshes[refreshHash]}, nil
		}
	}
	return nil, nil
}

// FindAccessTokenByRefresh 见 AccessTokenRecords。
func (m *MemoryRecords) FindAccessTokenByRefresh(_ context.Context, refreshHash string) (*AccessToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accesses[refreshHash]
	if !ok {
		return nil, nil
	}
	out := *a
	return &out, nil
}

// ExpireClient 见 ClientExpirer。
func (m *MemoryRecords) ExpireClient(_ context.Context, clientID string, now time.Time) (int64, error) {
	return m.expireGrants(now, func(_ account.UserID, client, _ string) bool { return client == clientID }), nil
}

// ExpireUser 这个用户名下的全部授权 (不论哪个客户端、哪个资源) 在 now 过期, 登记着的访问令牌一起作废; 返回 refresh 的条数。
func (m *MemoryRecords) ExpireUser(_ context.Context, userID account.UserID, now time.Time) (int64, error) {
	return m.expireGrants(now, func(user account.UserID, _, _ string) bool { return user == userID }), nil
}

// LastIssuedAt 这个用户名下每个客户端最近一次签出 resource 的访问令牌 (兑换或续期) 的时刻; 键是 client_id。
func (m *MemoryRecords) LastIssuedAt(_ context.Context, userID account.UserID, resource string) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]time.Time{}
	for refreshHash, a := range m.accesses {
		if rt := m.refreshes[refreshHash]; rt.UserID == userID && rt.Resource == resource && a.IssuedAt.After(out[rt.ClientID]) {
			out[rt.ClientID] = a.IssuedAt
		}
	}
	return out, nil
}
