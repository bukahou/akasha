package account

import (
	"context"
	"errors"
)

// ErrIdentityTaken 要加的上游身份已经属于另一个账号 (存储的 (provider, subject) 唯一约束撞了)。
var ErrIdentityTaken = errors.New("这个上游身份已属于另一个账号")

// IdentityLinker 一个账号的上游身份关联: 列出、加、删 (开绑定 / 解绑、或要在「登录方式」里列出上游时)。
// 它是 Store 之外的小接口: 内置 Engine、开了绑定与解绑的应用 (idp.Config.Identities) 另实现它。
type IdentityLinker interface {
	// GetIdentity 按 (provider, subject) 找这个上游身份属于哪个账号; 没有返回 nil 与 nil (与 Store.GetIdentity 同一个签名,
	// account.Store 的实现直接满足; 同样按逐字节比较)。绑定时库先用它查「已属别的账号」, 唯一约束兜底。
	GetIdentity(ctx context.Context, provider, subject string) (*FederatedIdentity, error)
	// ListIdentities 这个账号的全部上游身份关联。
	ListIdentities(ctx context.Context, userID UserID) ([]FederatedIdentity, error)
	// AddIdentity 给这个账号加一个上游身份关联; 已属于别的账号时返回 ErrIdentityTaken (由唯一约束兜底)。
	AddIdentity(ctx context.Context, userID UserID, fi FederatedIdentity) error
	// RemoveIdentity 删掉这个账号的一个上游身份关联; 本来就没有时返回 nil。
	RemoveIdentity(ctx context.Context, userID UserID, provider, subject string) error
}
