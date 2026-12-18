package account

import "context"

// Store 账号的存储: 用户与上游身份关联 (akasha 的实现是 users 与 federated_identities 两张表)。
// Service 与协议层只经它读写账号; 规则 (不认亲、一个上游身份一个账号、并发首登复用、资料刷新)
// 都在本包, 实现方只管存取。
//
// 这里【故意没有】按邮箱查用户的方法 —— 本服务不做邮箱认亲, 它没有用途。
// 不留作"以后可能有用": 一个现成的按邮箱查用户的方法, 就是在给恢复邮箱认亲留门。
type Store interface {
	// GetIdentity 按 (provider, subject) 找上游身份关联; 没有返回 nil 与 nil。
	GetIdentity(ctx context.Context, provider, subject string) (*FederatedIdentity, error)
	// GetUserByID 按用户编号取用户; 没有返回 nil 与 nil。
	GetUserByID(ctx context.Context, id UserID) (*User, error)
	// ExistsUsername 用户名是否已被占用。
	ExistsUsername(ctx context.Context, username string) (bool, error)
	// CreateUserWithIdentity 在【一个事务里】建用户与上游身份关联, 成功后 u.ID 与 fi.UserID 是新用户的编号。
	// 任一步失败 (含撞唯一约束) 两行都不留, 返回错误 —— 并发首登时由 Service 重查一次。
	CreateUserWithIdentity(ctx context.Context, u *User, fi *FederatedIdentity) error
	// UpdateProfile 用 p 覆盖用户的资料 (邮箱、是否验证、名字、头像); 用户名与状态不动。
	UpdateProfile(ctx context.Context, userID UserID, p Profile) error
}
