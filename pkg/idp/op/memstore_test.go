package op

import (
	"context"
	"sync"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// grantStoreUnderTest 流程测试要的存储能力 = 两个存储接口之和。
type grantStoreUnderTest interface {
	GrantRecords
	PairwiseSubStore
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

// setEnabled 改用户现在能不能用 (例如封禁)。
func (m *memUsers) setEnabled(id int64, enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byID[id].Enabled = enabled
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
