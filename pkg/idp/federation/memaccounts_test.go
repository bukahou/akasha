package federation

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// memAccounts account.Store 的内存实现, 只给测试用: 回调测试要真实走一遍 account.Service
// (建号、取用户、判封禁), 存放换成内存, 不需要数据库。数据库实现 (akasha 外壳的
// storage.AccountStore) 有它自己对着真实库的测试。
type memAccounts struct {
	mu         sync.Mutex
	users      map[account.UserID]*account.User
	identities map[[2]string]*account.FederatedIdentity // 键: (provider, subject)
	nextID     int64
}

var _ account.Store = (*memAccounts)(nil)

func newMemAccounts() *memAccounts {
	return &memAccounts{users: map[account.UserID]*account.User{}, identities: map[[2]string]*account.FederatedIdentity{}}
}

func (m *memAccounts) GetIdentity(_ context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fi, ok := m.identities[[2]string{provider, subject}]
	if !ok {
		return nil, nil
	}
	out := *fi
	return &out, nil
}

func (m *memAccounts) GetUserByID(_ context.Context, id account.UserID) (*account.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	out := *u
	return &out, nil
}

func (m *memAccounts) ExistsUsername(_ context.Context, username string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			return true, nil
		}
	}
	return false, nil
}

// CreateUserWithIdentity 同一 (provider, subject) 已有关联时报错, 什么都不留 (对应唯一约束)。
func (m *memAccounts) CreateUserWithIdentity(_ context.Context, u *account.User, fi *account.FederatedIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{fi.Provider, fi.Subject}
	if _, ok := m.identities[key]; ok {
		return errors.New("唯一键冲突")
	}
	m.nextID++
	// 编号故意不是数字: 库把它当不透明的字符串
	id := account.UserID(fmt.Sprintf("user-%d", m.nextID))
	u.ID, fi.UserID = id, id
	storedUser, storedIdentity := *u, *fi
	m.users[u.ID] = &storedUser
	m.identities[key] = &storedIdentity
	return nil
}

func (m *memAccounts) UpdateProfile(_ context.Context, userID account.UserID, p account.Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return errors.New("用户不存在")
	}
	u.Email, u.EmailVerified, u.Name, u.AvatarURL = p.Email, p.EmailVerified, p.Name, p.AvatarURL
	return nil
}

// setEnabled 改用户现在能不能用 (例如封禁)。
func (m *memAccounts) setEnabled(id account.UserID, enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[id].Enabled = enabled
}
