package account

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// MemoryStore Store 的内存实现: 进程内、不持久化, 重启即丢。给测试与示例用。
// 用户编号形如 "mem-user-1" (故意不是整数: 库把编号当不透明的字符串)。
// 另实现 Eraser (注销时停用、删除)。
type MemoryStore struct {
	mu         sync.Mutex
	users      map[UserID]*User
	identities map[[2]string]*FederatedIdentity // 键: (provider, subject)
	// deleting 正在注销的用户 (MarkDeleting 之后 GetUserByID 给出的 Enabled 恒为 false)
	deleting map[UserID]bool
	nextID   int64
}

var (
	_ Store  = (*MemoryStore)(nil)
	_ Eraser = (*MemoryStore)(nil)
)

// 内存实现的错误 (与数据库实现撞唯一约束、找不到行相当)。
var (
	errMemIdentityTaken = errors.New("上游身份已关联到别的账号")
	errMemUsernameTaken = errors.New("用户名已被占用")
	errMemNoSuchUser    = errors.New("用户不存在")
)

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{users: map[UserID]*User{}, identities: map[[2]string]*FederatedIdentity{}, deleting: map[UserID]bool{}}
}

func (m *MemoryStore) GetIdentity(_ context.Context, provider, subject string) (*FederatedIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fi, ok := m.identities[[2]string{provider, subject}]
	if !ok {
		return nil, nil
	}
	out := *fi
	return &out, nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id UserID) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	out := *u
	out.Enabled = out.Enabled && !m.deleting[id]
	return &out, nil
}

func (m *MemoryStore) ExistsUsername(_ context.Context, username string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usernameTaken(username), nil
}

func (m *MemoryStore) usernameTaken(username string) bool {
	for _, u := range m.users {
		if u.Username == username {
			return true
		}
	}
	return false
}

// CreateUserWithIdentity 同一 (provider, subject) 已有关联、或用户名已被占用时报错, 什么都不留
// (与数据库实现的唯一约束相当)。用户名为空 = 没有用户名 (账号策略可以不起), 不参与唯一性。
func (m *MemoryStore) CreateUserWithIdentity(_ context.Context, u *User, fi *FederatedIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{fi.Provider, fi.Subject}
	if _, ok := m.identities[key]; ok {
		return errMemIdentityTaken
	}
	if u.Username != "" && m.usernameTaken(u.Username) {
		return errMemUsernameTaken
	}
	for _, other := range m.users {
		if other.InternalID == u.InternalID {
			// 两个用户共用一个稳定键 = 共用每个客户端的 sub
			return ErrInternalIDTaken
		}
	}
	m.nextID++
	id := UserID(fmt.Sprintf("mem-user-%d", m.nextID))
	u.ID, fi.UserID, fi.ID = id, id, m.nextID
	storedUser, storedIdentity := *u, *fi
	m.users[u.ID] = &storedUser
	m.identities[key] = &storedIdentity
	return nil
}

func (m *MemoryStore) UpdateProfile(_ context.Context, userID UserID, p Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return errMemNoSuchUser
	}
	u.Email, u.EmailVerified, u.Name, u.AvatarURL = p.Email, p.EmailVerified, p.Name, p.AvatarURL
	return nil
}

// SetEnabled 改用户现在能不能用 (例如封禁)。用户不存在时返回错误。
func (m *MemoryStore) SetEnabled(id UserID, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return errMemNoSuchUser
	}
	u.Enabled = enabled
	return nil
}

// MarkDeleting 用户不存在时返回 nil (注销重跑时)。
func (m *MemoryStore) MarkDeleting(_ context.Context, userID UserID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; ok {
		m.deleting[userID] = true
	}
	return nil
}

// DeleteUser 删掉用户与它的全部上游身份关联; 用户不存在时返回 nil。
func (m *MemoryStore) DeleteUser(_ context.Context, userID UserID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, fi := range m.identities {
		if fi.UserID == userID {
			delete(m.identities, key)
		}
	}
	delete(m.users, userID)
	delete(m.deleting, userID)
	return nil
}
