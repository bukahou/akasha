package account

import (
	"context"
	"errors"
)

// Store 账号的存储: 用户与上游身份关联 (akasha 的实现是 users 与 federated_identities 两张表)。
// Service 与协议层只经它读写账号; 规则 (不认亲、一个上游身份一个账号、并发首登复用、资料刷新)
// 都在本包, 实现方只管存取。
//
// 这里【故意没有】按邮箱查用户的方法 —— 本服务不做邮箱认亲, 它没有用途。
// 不留作"以后可能有用": 一个现成的按邮箱查用户的方法, 就是在给恢复邮箱认亲留门。
type Store interface {
	// GetIdentity 按 (provider, subject) 找上游身份关联; 没有返回 nil 与 nil。
	//
	// 逐字节比较: 大小写、重音、全半角不同就是另一个人。数据库默认的排序规则常常不分这些 (例如 MySQL 8 的
	// utf8mb4_0900_ai_ci), 这两列要指定按字节比较的 (utf8mb4_0900_bin、VARBINARY)。交回的 Provider 与 Subject 必须是
	// 存着的值: 库逐字节核对它们与问的相同, 不同就以 ErrIdentityMismatch 失败 (不登进别人的账号)。
	GetIdentity(ctx context.Context, provider, subject string) (*FederatedIdentity, error)
	// GetUserByID 按用户编号取用户; 没有返回 nil 与 nil。
	GetUserByID(ctx context.Context, id UserID) (*User, error)
	// ExistsUsername 用户名是否已被占用: 凡是会让建号撞唯一约束的行都要算进去, 包括这个存储别的方法看不见的
	// (例如与本地账号共用一张用户表、而本存储只读第三方账号时, 本地账号的用户名)。漏了的话, 起出来的名字每次都
	// 撞约束, 这个人永远登录不了。不起用户名的应用 (NoUsername) 用不到它。
	ExistsUsername(ctx context.Context, username string) (bool, error)
	// CreateUserWithIdentity 在【一个事务里】建用户与上游身份关联, 成功后 u.ID 与 fi.UserID 是新用户的编号。
	// 任一步失败 (含撞唯一约束) 两行都不留, 返回错误 —— 并发首登时由 Service 重查一次。
	//
	// 交来的资料不超过 MaxEmailLength、MaxNameLength、MaxAvatarURLLength 个字 (库收拾过), 库起的用户名不超过
	// MaxUsernameLength 个字: 列至少要有这么宽, 否则资料长的人建不成号。UpdateProfile 收到的资料同样。
	CreateUserWithIdentity(ctx context.Context, u *User, fi *FederatedIdentity) error
	// UpdateProfile 用 p 覆盖用户的资料 (邮箱、是否验证、名字、头像); 用户名与状态不动。
	UpdateProfile(ctx context.Context, userID UserID, p Profile) error
}

// IdentityFinder 按上游身份找关联 (Store 与 IdentityLinker 都满足)。
type IdentityFinder interface {
	GetIdentity(ctx context.Context, provider, subject string) (*FederatedIdentity, error)
}

// ErrIdentityMismatch 存储取回的上游身份不是问的那一个 (多半是表的排序规则不按字节比较, 见 Store.GetIdentity)。
var ErrIdentityMismatch = errors.New("存储取回的上游身份与要找的不同 (provider 与 subject 要按字节比较)")

// FindIdentity 按 (provider, subject) 找上游身份关联, 并核对交回的就是问的那一个 (逐字节); 没有返回 nil 与 nil,
// 不同返回 ErrIdentityMismatch。按上游身份认人的地方都走它, 不直接用存储交回的那一行。
func FindIdentity(ctx context.Context, finder IdentityFinder, provider, subject string) (*FederatedIdentity, error) {
	fi, err := finder.GetIdentity(ctx, provider, subject)
	if err != nil || fi == nil {
		return nil, err
	}
	if fi.Provider != provider || fi.Subject != subject {
		return nil, ErrIdentityMismatch
	}
	return fi, nil
}
