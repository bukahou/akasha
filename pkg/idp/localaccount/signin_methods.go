package localaccount

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 登录方式: 口令 (本地凭据) 与上游身份 (关联) 并列, 一个账号可以有多条。规则在 account
// (一个上游身份只属于一个账号、最后一种不能去掉), 这里只把两边合起来、加上近期认证、事件与通知。

// UpstreamIdentity 绑定时交上来的上游身份 (应用已经走完一次上游往返、验完了令牌)。
type UpstreamIdentity struct {
	Provider string
	Subject  string
	// Email 上游给的邮箱: 只记在关联上供审计, 不当已验证的邮箱用 (那只是上游的说法)
	Email string
}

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

// localMethodCount 给 account 的规则重数本地凭据用。
func (a *Accounts) localMethodCount(userID account.UserID) account.LocalMethods {
	return func(ctx context.Context) (int, error) {
		n, _, err := a.localMethods(ctx, userID)
		return n, err
	}
}

// methodsOf 一个账号的全部登录方式 (不要求账号可用: 管理面也看停用的账号)。
func (a *Accounts) methodsOf(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	if userID == "" {
		return nil, newError(CodeInvalidRequest, "要带用户编号")
	}
	user, err := a.cfg.Users.GetUserByID(ctx, userID)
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
	count, ids, err := account.CountSignInMethods(ctx, a.cfg.Identities, userID, local)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取上游身份失败", err)
	}
	removable := count.Removable()
	out := make([]SignInMethod, 0, count.Total())
	if local > 0 {
		out = append(out, SignInMethod{Kind: MethodPassword, CreatedAt: rec.ChangedAt, Removable: removable})
	}
	for _, fi := range ids {
		out = append(out, SignInMethod{
			Kind: MethodUpstream, ID: fi.Provider + ":" + fi.Subject, Provider: fi.Provider, Subject: fi.Subject,
			Label: fi.Provider, CreatedAt: fi.CreatedAt, Removable: removable,
		})
	}
	return out, nil
}

// List 一个账号的登录方式 (给「登录方式」页): 口令 (有的话) 与绑着的上游身份, 各自能不能单独去掉。
func (m *SignInMethods) List(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	return m.a.methodsOf(ctx, userID)
}

// LinkUpstream 给账号绑一个上游身份 (应用已经走完一次上游往返; 往返要由带会话与 CSRF 防护的后端请求发起,
// 不能是可以直接打开的链接)。要近期认证。已属本账号 → 成功 (什么都不写); 已属别的账号 → identity_taken (不合并)。
// 绑上之后一定通知 (加了一种登录方式; 通知不可关)。
func (m *SignInMethods) LinkUpstream(ctx context.Context, proof Authentication, id UpstreamIdentity) error {
	a := m.a
	if a.cfg.Identities == nil {
		return configErr("绑定上游身份要 Identities")
	}
	if id.Provider == "" || id.Subject == "" {
		return newError(CodeInvalidRequest, "绑定要带上游名与上游编号")
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return err
	}
	user, err := a.usableUser(ctx, proof.UserID)
	if err != nil {
		return err
	}
	added, err := account.LinkIdentity(ctx, a.cfg.Identities, user.ID, account.FederatedIdentity{
		Provider: id.Provider, Subject: id.Subject, Email: id.Email, CreatedAt: a.now(),
	})
	switch {
	case errors.Is(err, account.ErrIdentityTaken):
		a.emit(ctx, audit.Event{Kind: audit.IdentityLinkFailed, UserID: user.ID, Provider: id.Provider, Reason: string(CodeIdentityTaken)})
		return newError(CodeIdentityTaken, "这个上游身份已属于另一个账号")
	case err != nil:
		a.emit(ctx, audit.Event{Kind: audit.IdentityLinkFailed, UserID: user.ID, Provider: id.Provider, Reason: string(CodeLookupUnavailable), Detail: err.Error()})
		return wrapError(CodeLookupUnavailable, "绑定上游身份失败", err)
	case !added:
		return nil
	}
	a.emit(ctx, audit.Event{Kind: audit.IdentityLinked, UserID: user.ID, Provider: id.Provider})
	a.notifyUser(ctx, user.ID, messages.NoticeIdentityLinked)
	return nil
}

// UnlinkUpstream 解绑账号的一个上游身份 (provider 是身份键, 与 Methods.List 列出的 Provider 相同)。要近期认证。没绑在这个
// 账号上 → identity_not_linked; 解绑之后一种登录方式都不剩 → last_sign_in_method (这两种都什么都不动)。解绑了发通知 (可关)。
func (m *SignInMethods) UnlinkUpstream(ctx context.Context, proof Authentication, provider, subject string) error {
	a := m.a
	if a.cfg.Identities == nil {
		return configErr("解绑上游身份要 Identities")
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return err
	}
	user, err := a.usableUser(ctx, proof.UserID)
	if err != nil {
		return err
	}
	err = account.UnlinkIdentity(ctx, a.cfg.Identities, user.ID, provider, subject, a.localMethodCount(user.ID))
	switch {
	case errors.Is(err, account.ErrLastSignInMethod):
		return newError(CodeLastSignInMethod, "这是账号仅剩的一种登录方式")
	case errors.Is(err, account.ErrIdentityNotLinked):
		return newError(CodeIdentityNotLinked, "这个账号没有绑这个上游身份 (provider 要的是身份键)")
	case err != nil:
		return wrapError(CodeLookupUnavailable, "解绑上游身份失败", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.IdentityUnlinked, UserID: user.ID, Provider: provider})
	a.notifyUser(ctx, user.ID, messages.NoticeIdentityUnlinked)
	return nil
}

// keepLastMethod 去掉口令之后再数一遍 (「数一遍再删」不是原子的, 口令与上游身份常在两个存储): 一种都不剩 (同时有别的
// 请求解绑了仅剩的上游身份) 或数不了时, 口令还空着就把它放回去, 回 last_sign_in_method —— 至少留下一种。
func (a *Accounts) keepLastMethod(ctx context.Context, userID account.UserID, rec PasswordRecord) error {
	local, cur, err := a.localMethods(ctx, userID)
	if err == nil {
		var count account.SignInMethodCount
		if count, _, err = account.CountSignInMethods(ctx, a.cfg.Identities, userID, local); err == nil && count.Total() > 0 {
			return nil
		}
	}
	if err == nil && cur.Hash == "" {
		err = a.cfg.Passwords.SavePassword(ctx, userID, rec)
	}
	if err != nil {
		return wrapError(CodeLastSignInMethod, "去掉口令之后核对不了还剩几种登录方式, 也没能放回去", err)
	}
	return newError(CodeLastSignInMethod, "口令是账号仅剩的一种登录方式")
}

// Remove 去掉账号的口令。要近期认证。账号本来没有 (认得出的) 口令 → 成功 (什么都不做); 去掉之后一种登录方式都不剩
// → last_sign_in_method。不吊销会话 (只是少了一种登录方式); 发通知 (可关)。
func (p *PasswordSettings) Remove(ctx context.Context, proof Authentication) error {
	a := p.a
	if a.hasher == nil {
		return configErr("没有配置口令 (Passwords)")
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return err
	}
	user, err := a.usableUser(ctx, proof.UserID)
	if err != nil {
		return err
	}
	local, rec, err := a.localMethods(ctx, user.ID)
	if err != nil || local == 0 {
		return err
	}
	count, _, err := account.CountSignInMethods(ctx, a.cfg.Identities, user.ID, local)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取上游身份失败", err)
	}
	if count.CheckRemoval(1) != nil {
		return newError(CodeLastSignInMethod, "口令是账号仅剩的一种登录方式")
	}
	if err := a.cfg.Passwords.RemovePassword(ctx, user.ID); err != nil {
		return wrapError(CodeLookupUnavailable, "去掉口令失败", err)
	}
	if err := a.keepLastMethod(ctx, user.ID, rec); err != nil {
		return err
	}
	a.emit(ctx, audit.Event{Kind: audit.PasswordRemoved, UserID: user.ID})
	a.notifyUser(ctx, user.ID, messages.NoticePasswordRemoved)
	return nil
}

// EngineHooks 用法 ③ (与 Engine 一起内置): 交给 idp.Config.AccountPolicy.Local 的几样 ——
//   - 本地口令也算一种登录方式: Engine 解绑上游时「最后一种不能去掉」算上它; 有口令的账号经上游登录时不被覆盖邮箱、
//     上游没给的名字与头像不被清空
//   - 注销时清本模块的数据 (Engine.DeleteAccount 的第 4 步 = Deletion.EraseLocalData)
//   - Engine 绑定、解绑上游之后通知本人 (与 Methods.LinkUpstream / UnlinkUpstream 同样的信: 绑定的不可关, 解绑的可关)
//
// 要 Config.PairedWithEngine (否则回配置错误): 接上 Engine 之后注销改由 Engine 编排, 本模块的 Deletion.Delete 与
// Admin.DeleteAccount 不再可用 —— 从用法 ① 升上来的应用原来调它们的地方要改成 Engine.DeleteAccount / AdminDeleteAccount。
func (a *Accounts) EngineHooks() (account.LocalAccountHooks, error) {
	if !a.cfg.PairedWithEngine {
		return account.LocalAccountHooks{}, configErr("EngineHooks 要 Config.PairedWithEngine (与 Engine 一起内置): " +
			"注销改由 Engine 编排 (Engine.DeleteAccount、AdminDeleteAccount), 本模块的 Deletion.Delete 与 Admin.DeleteAccount 不再可用")
	}
	return account.LocalAccountHooks{
		// 近期认证窗口只有一个出处: Engine 取本模块的 (idp.SignIn.ReauthWindow 另给了不同的值时装配失败)
		ReauthWindow: a.policy.ReauthWindow,
		SignInMethods: func(ctx context.Context, userID account.UserID) (int, error) {
			n, _, err := a.localMethods(ctx, userID)
			return n, err
		},
		EraseLocalData: a.Deletion.EraseLocalData,
		MethodsChanged: func(ctx context.Context, userID account.UserID, change account.MethodChange) {
			switch change {
			case account.UpstreamLinked:
				a.notifyUser(ctx, userID, messages.NoticeIdentityLinked)
			case account.UpstreamUnlinked:
				a.notifyUser(ctx, userID, messages.NoticeIdentityUnlinked)
			}
		},
	}, nil
}
