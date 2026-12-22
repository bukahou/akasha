package idp

import (
	"context"
	"errors"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// DeletionConfig 注销 (Engine.DeleteAccount、AdminDeleteAccount) 要的。零值 = 这两个入口回 ErrNotConfigured。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用的第三方账号改用 sociallogin.SocialLogin 的 DeleteAccount / AdminDeleteAccount 注销, 本地账号用 localaccount 的 Deletion.Delete / Admin.DeleteAccount。
type DeletionConfig struct {
	// Eraser 应用实现: 停用 (第 3 步, 之后 Enabled 恒为 false) 与删用户 (第 7 步, 用户行 + 上游身份关联, 一个事务)。
	// 两个方法都要幂等。给了它就开注销 (还要 Grants 与 Config.Tombstones)
	Eraser account.Eraser
	// Grants 第 5 步: 按用户清授权码、refresh、同意记录、pairwise 映射 (sqlstore.Records 与 store.Memory 实现)
	Grants store.UserGrantEraser
	// RevokeUpstream 第 6 步, 可选: 撤销用户在各上游给本应用的授权。identities 是这个账号绑着的上游身份。要幂等; 返回错误时
	// 注销停在这一步。nil = 跳过。库不保存、也不交出上游签给本应用的令牌: 撤销接口要上游令牌的上游 (如「用 Apple 登录」),
	// 在库交出上游令牌之前接不了
	RevokeUpstream func(ctx context.Context, userID account.UserID, identities []account.FederatedIdentity) error
}

// configured 给了其中任何一样。
func (d DeletionConfig) configured() bool {
	return d.Eraser != nil || d.Grants != nil || d.RevokeUpstream != nil
}

// DeleteAccount 自助注销: proof 是应用会话里的认证 (经上游登录的), 要近期认证 (不够回 ErrReauthenticate)。多数上游不会
// 真的让用户重输凭据, 应用的页面要再加一步明确的确认。
//
// 跑注销编排 (account.Deletion; 没有本地数据那一步: 账号只经上游登录建): ① 近期认证 → ② hooks.Before (返回错误即否决,
// 什么都不动) → ③ 停用 (Deletion.Eraser.MarkDeleting; 之后把稳定键记进墓碑) → ⑤ 协议状态 (授权码、refresh、
// 同意记录、pairwise 映射; Deletion.Grants) → ⑥ 上游撤销 (Deletion.RevokeUpstream, 可选) → ⑦ 删用户
// (Deletion.Eraser.DeleteUser) → ⑧ hooks.After (应用删业务数据)。每一步幂等; 某一步失败就停, 返回 *account.DeletionError
// (errors.As 取 Step) 并发 account.deletion_failed; 再调一次从头走。第 ③ 步最先动数据, 所以中途失败的账号也已经不能用了:
// 自助注销在那之后失败时本人已登录不了, 由应用在服务端重试 AdminDeleteAccount。从第 ③ 步起不随 ctx 取消, 总时限是
// account.DeletionTimeout。
//
// 已签出的 access token 在有效期内仍能被离线验过。没开注销 (Deletion.Eraser) → ErrNotConfigured; 托管形 → ErrNotEmbedded。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用的第三方账号改用 sociallogin.SocialLogin 的 DeleteAccount / AdminDeleteAccount 注销, 本地账号用 localaccount 的 Deletion.Delete / Admin.DeleteAccount。
func (e *Engine) DeleteAccount(ctx context.Context, proof Authenticated, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	a := e.acct
	if a == nil {
		return nil, ErrNotEmbedded
	}
	if a.deletion.Eraser == nil {
		return nil, fmt.Errorf("%w: 注销要 Config.Deletion", ErrNotConfigured)
	}
	if err := a.recent(proof); err != nil {
		return nil, err
	}
	return a.deleteAccount(ctx, proof.UserID, hooks)
}

// AdminDeleteAccount 管理员删人: 与 DeleteAccount 同一个编排, 免近期认证 (调用方自己核对操作者的权限, 宜先要操作者的近期认证)。
// 应用自己删用户的任何路径 (管理页、批处理、合规删除) 都要走它: 库的表没有外键连应用的用户表, 直接删用户行会把
// 授权码、refresh、同意记录、pairwise 映射留下, 也不留墓碑 (同一个上游身份再来登录会算出已删账号的 sub)。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用的第三方账号改用 sociallogin.SocialLogin 的 DeleteAccount / AdminDeleteAccount 注销, 本地账号用 localaccount 的 Deletion.Delete / Admin.DeleteAccount。
func (e *Engine) AdminDeleteAccount(ctx context.Context, userID account.UserID, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	a := e.acct
	if a == nil {
		return nil, ErrNotEmbedded
	}
	if a.deletion.Eraser == nil {
		return nil, fmt.Errorf("%w: 注销要 Config.Deletion", ErrNotConfigured)
	}
	if userID == "" {
		return nil, errNotSignedIn
	}
	return a.deleteAccount(ctx, userID, hooks)
}

// deleteAccount 装上各步, 跑编排, 发事件。Before 否决时它的错误原样交还。
func (a *accountSide) deleteAccount(ctx context.Context, userID account.UserID, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	d := account.Deletion{
		Eraser: buryingEraser{a: a},
		Grants: a.deletion.Grants.EraseUserGrants,
		Progress: func(ctx context.Context, step account.DeletionStep) {
			if step == account.DeletionDisable {
				a.emit(ctx, audit.Event{Kind: audit.AccountDeletionStarted, UserID: userID})
			}
		},
	}
	if revoke := a.deletion.RevokeUpstream; revoke != nil {
		d.Upstream = func(ctx context.Context, userID account.UserID) error {
			var ids []account.FederatedIdentity
			if a.identities != nil {
				var err error
				if ids, err = a.identities.ListIdentities(ctx, userID); err != nil {
					return fmt.Errorf("列出上游身份: %w", err)
				}
			}
			return revoke(ctx, userID, ids)
		}
	}
	report, err := d.Run(ctx, userID, hooks)
	// 注销从停用起不随请求取消 (account.Deletion), 结果也照样要留下: 用户关掉页面时, 应用的观察者拿到的不是已取消的 ctx
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		var de *account.DeletionError
		if !errors.As(err, &de) {
			de = &account.DeletionError{Err: err}
		}
		a.emit(ctx, audit.Event{Kind: audit.AccountDeletionFailed, UserID: userID, Reason: string(de.Step), Detail: err.Error()})
		if de.Step == account.DeletionBefore && hooks.Before != nil {
			return report, de.Err
		}
		return report, err
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountDeleted, UserID: userID})
	return report, nil
}

// buryingEraser 应用的 Eraser, 停用那一步里顺带把用户的稳定键记进墓碑: 停用之前读用户 (不靠「正在注销的用户照常读得到」),
// 停用成功之后记 (Before 已经放行, 注销一定往下走; 万一之后一直失败, 账号已停用、稳定键本来就被它自己占着, 记了也无害)。
// 删用户在后面, 所以删掉了就一定记过; 重跑时照样记一次 (幂等)。用户已不存在 (上一次删完了) 就没有可记的。
type buryingEraser struct{ a *accountSide }

func (b buryingEraser) MarkDeleting(ctx context.Context, userID account.UserID) error {
	u, err := b.a.store.GetUserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("读取用户: %w", err)
	}
	if err := b.a.deletion.Eraser.MarkDeleting(ctx, userID); err != nil {
		return err
	}
	if u == nil {
		return nil
	}
	if err := b.a.tombstones.BuryStableKey(ctx, account.StableKeyDigest(u.InternalID), b.a.now()); err != nil {
		return fmt.Errorf("稳定键记进墓碑: %w", err)
	}
	return nil
}

func (b buryingEraser) DeleteUser(ctx context.Context, userID account.UserID) error {
	return b.a.deletion.Eraser.DeleteUser(ctx, userID)
}
