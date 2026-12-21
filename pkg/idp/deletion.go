package idp

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// DeletionConfig 注销 (Engine.DeleteAccount、AdminDeleteAccount) 要的。零值 = 这两个入口回 ErrNotConfigured。
type DeletionConfig struct {
	// Eraser 应用实现: 停用 (第 3 步, 之后 Enabled 恒为 false) 与删用户 (第 7 步, 用户行 + 上游身份关联, 一个事务)。
	// 两个方法都要幂等。给了它就开注销 (还要 Grants 与 Config.Tombstones)
	Eraser account.Eraser
	// Grants 第 5 步: 按用户清授权码、refresh、同意记录、pairwise 映射 (sqlstore.Records 与 store.Memory 实现)
	Grants store.UserGrantEraser
	// RevokeUpstream 第 6 步, 可选: 撤销用户在各上游给本应用的授权 (例如「用 Apple 登录」要求注销时调 Apple 的撤销接口)。
	// identities 是这个账号绑着的上游身份。要幂等; 返回错误时注销停在这一步。nil = 跳过
	RevokeUpstream func(ctx context.Context, userID account.UserID, identities []account.FederatedIdentity) error
}

// configured 给了其中任何一样。
func (d DeletionConfig) configured() bool {
	return d.Eraser != nil || d.Grants != nil || d.RevokeUpstream != nil
}
