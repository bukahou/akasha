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
