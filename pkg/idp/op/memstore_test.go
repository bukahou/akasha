package op

import (
	"context"
	"fmt"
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
	byID   map[account.UserID]*account.User
	nextID int64
}

var _ UserReader = (*memUsers)(nil)

func newMemUsers() *memUsers {
	return &memUsers{byID: map[account.UserID]*account.User{}}
}

// add 登记一个用户并分配编号, 返回带编号的副本。编号故意不是数字: 库把它当不透明的字符串。
func (m *memUsers) add(u account.User) account.User {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	u.ID = account.UserID(fmt.Sprintf("user-%d", m.nextID))
	stored := u
	m.byID[u.ID] = &stored
	return u
}

// setEnabled 改用户现在能不能用 (例如封禁)。
func (m *memUsers) setEnabled(id account.UserID, enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byID[id].Enabled = enabled
}

func (m *memUsers) GetUserByID(_ context.Context, id account.UserID) (*account.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byID[id]
	if !ok {
		return nil, nil
	}
	out := *u
	return &out, nil
}
