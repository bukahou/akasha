package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
)

// 登录方式: 本模块的账号只有本地凭据 (第一阶段只有口令; 第二阶段的 passkey 也在这里)。本模块不认识上游身份: 第三方登录的
// 账号与本地账号互不相通, 由应用的另一个入口管。

// localMethods 账号的本地第一因素凭据有几条 (有认得出的口令算 1), 与口令记录。
func (a *Accounts) localMethods(ctx context.Context, userID account.UserID) (int, PasswordRecord, error) {
	if a.cfg.Passwords == nil {
		return 0, PasswordRecord{}, nil
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return 0, rec, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	if passwordhash.Recognized(rec.Hash) {
		return 1, rec, nil
	}
	return 0, rec, nil
}

// methodsOf 一个账号的全部登录方式 (不要求账号可用: 管理面也看停用的账号)。第一阶段只有口令, 它就是唯一的第一因素,
// 所以不能单独去掉 (Removable 为 false)。
func (a *Accounts) methodsOf(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	if userID == "" {
		return nil, newError(CodeInvalidRequest, "要带用户编号")
	}
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if user == nil {
		return nil, newError(CodeUserNotFound, "用户不存在")
	}
	local, rec, err := a.localMethods(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]SignInMethod, 0, 1)
	if local > 0 {
		out = append(out, SignInMethod{Kind: MethodPassword, CreatedAt: rec.ChangedAt})
	}
	return out, nil
}

// List 一个账号的登录方式 (给「登录方式」页): 口令 (有的话), 能不能单独去掉。
func (m *SignInMethods) List(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	return m.a.methodsOf(ctx, userID)
}
