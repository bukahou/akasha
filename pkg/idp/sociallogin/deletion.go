package sociallogin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// 注销: 编排在 account.Deletion (步骤的顺序只写一份), 本入口只跑其中四步 —— 否决 (DeleteHooks.Before) → 停用
// (Eraser.MarkDeleting) → 删用户 (Eraser.DeleteUser) → 应用删业务数据 (DeleteHooks.After)。没有本地数据 (口令、会话
// 归应用或本地注册入口)、没有协议状态 (本入口不签发)、不撤销上游授权 (库不保存上游令牌), 也不记住删掉的账号
// (没有要防撞的编号: 本入口不给任何人算 sub)。
//
// 只给第三方账号 (经本入口建的) 用: 本地账号走本地注册入口的注销, 那里还要清口令、会话与待用的码。

// signInSkew 应用交回的登录时刻最多可以比本机时钟晚多少 (多个实例之间的时钟差)。
const signInSkew = time.Minute

// DeleteAccount 本人注销: who.At 到现在超出 Deletion.ReauthWindow (或是零值、在将来) → ErrReauthenticate, 什么都不动;
// 应用让用户再点一次登录按钮, 回来之后拿新的 At 再调。多数上游不会真的让用户重输凭据, 应用的页面要写明删的是哪个账号、
// 再加一步明确的确认。
//
// 跑 hooks.Before (返回错误即否决, 原样交还, 什么都不动) → 停用 → 删用户 → hooks.After。每一步幂等; 某一步失败就停,
// 返回 *account.DeletionError (errors.As 取 Step) 并发 account.deletion_failed; 再调一次从头走。停用最先动数据, 所以
// 中途失败的账号已经登录不了: 那之后的重试由应用在服务端调 AdminDeleteAccount。没开注销 → ErrNotConfigured。
// 从停用起不随 ctx 取消 (用户关掉页面也做完), 总时限是 account.DeletionTimeout, hooks.After 也算在内。
func (s *SocialLogin) DeleteAccount(ctx context.Context, who SignedIn, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	if s.eraser == nil {
		return nil, fmt.Errorf("%w: 注销要 Config.Deletion.Eraser", ErrNotConfigured)
	}
	if who.UserID == "" {
		return nil, errNoUserID
	}
	if err := s.signedInRecently(who.At); err != nil {
		return nil, err
	}
	return s.deleteAccount(ctx, who.UserID, hooks)
}

// AdminDeleteAccount 管理员删人: 与 DeleteAccount 同一个编排, 免「刚登录过」(调用方自己核对操作者的权限)。
// 应用自己删第三方账号的任何路径 (管理页、批处理、合规删除、自助注销中途失败后的重试) 都走它。
// 操作者经 audit.WithActor 放进 ctx, 注销的事件带上它 (Event.Actor)。
func (s *SocialLogin) AdminDeleteAccount(ctx context.Context, userID account.UserID, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	if s.eraser == nil {
		return nil, fmt.Errorf("%w: 注销要 Config.Deletion.Eraser", ErrNotConfigured)
	}
	if userID == "" {
		return nil, errNoUserID
	}
	return s.deleteAccount(ctx, userID, hooks)
}

// signedInRecently 登录时刻不是零值、不在将来 (容 signInSkew), 到现在不超过 ReauthWindow。
func (s *SocialLogin) signedInRecently(at time.Time) error {
	now := s.now()
	if at.IsZero() || at.After(now.Add(signInSkew)) {
		return fmt.Errorf("%w: 登录时刻为零值或在将来", ErrReauthenticate)
	}
	if now.Sub(at) > s.window {
		return fmt.Errorf("%w: 注销要 %s 之内登录过", ErrReauthenticate, s.window)
	}
	return nil
}

// deleteAccount 跑编排, 发事件 (带 ctx 里的操作者)。Before 否决时它的错误原样交还。
func (s *SocialLogin) deleteAccount(ctx context.Context, userID account.UserID, hooks account.DeleteHooks) (*account.DeletionReport, error) {
	actor := audit.ActorFrom(ctx)
	d := account.Deletion{
		Eraser: s.eraser,
		Progress: func(ctx context.Context, step account.DeletionStep) {
			if step == account.DeletionDisable {
				s.emit(ctx, audit.Event{Kind: audit.AccountDeletionStarted, UserID: userID, Actor: actor})
			}
		},
	}
	report, err := d.Run(ctx, userID, hooks)
	// 注销从停用起不随请求取消 (account.Deletion), 结果也照样要留下: 用户关掉页面时, 应用的观察者拿到的不是已取消的 ctx
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		var de *account.DeletionError
		if !errors.As(err, &de) {
			de = &account.DeletionError{Err: err}
		}
		s.emit(ctx, audit.Event{Kind: audit.AccountDeletionFailed, UserID: userID, Reason: string(de.Step), Actor: actor, Detail: err.Error()})
		if de.Step == account.DeletionBefore && hooks.Before != nil {
			return report, de.Err
		}
		return report, err
	}
	s.emit(ctx, audit.Event{Kind: audit.AccountDeleted, UserID: userID, Actor: actor})
	return report, nil
}
