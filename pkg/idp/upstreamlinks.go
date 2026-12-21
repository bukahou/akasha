package idp

import (
	"context"
	"errors"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// LinkedUpstreams userID 绑着的上游身份 (给「登录方式」页; Provider 是身份键)。装了本地账号模块的应用用
// accounts.Methods.List (口令与上游身份一起列出, 带「能不能单独去掉」)。没开 (Config.Identities) → ErrNotConfigured。
func (e *Engine) LinkedUpstreams(ctx context.Context, userID account.UserID) ([]account.FederatedIdentity, error) {
	a := e.acct
	switch {
	case a == nil:
		return nil, ErrNotEmbedded
	case a.identities == nil:
		return nil, fmt.Errorf("%w: 列出上游身份要 Config.Identities", ErrNotConfigured)
	case userID == "":
		return nil, errNotSignedIn
	}
	ids, err := a.identities.ListIdentities(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("列出上游身份: %w", err)
	}
	return ids, nil
}

// UnlinkUpstream 已登录的 who 解绑一个上游身份 (provider 是身份键, 与 LinkedUpstreams 列出的相同)。要近期认证
// (不够回 ErrReauthenticate)。本来就没绑 → 成功 (什么都不做); 去掉之后一种登录方式都不剩 → ErrLastSignInMethod
// (与 accounts.Methods.UnlinkUpstream 同一条规则; 装了本地账号模块时口令也算一种, 经 AccountPolicy.Local 问到)。
// 解绑了发 identity.unlinked 并经 AccountPolicy.Local 通知本人。
func (e *Engine) UnlinkUpstream(ctx context.Context, who Authenticated, provider, subject string) error {
	a := e.acct
	switch {
	case a == nil:
		return ErrNotEmbedded
	case a.identities == nil:
		return fmt.Errorf("%w: 解绑上游身份要 Config.Identities", ErrNotConfigured)
	}
	if err := a.recent(who); err != nil {
		return err
	}
	if _, err := a.usableUser(ctx, who.UserID); err != nil {
		return err
	}
	removed, err := account.UnlinkIdentity(ctx, a.identities, who.UserID, provider, subject, a.localMethods(who.UserID))
	switch {
	case errors.Is(err, account.ErrLastSignInMethod):
		return err
	case err != nil:
		return fmt.Errorf("解绑上游身份: %w", err)
	case !removed:
		return nil
	}
	a.emit(ctx, audit.Event{Kind: audit.IdentityUnlinked, UserID: who.UserID, Provider: provider})
	a.notifyMethods(ctx, who.UserID, account.UpstreamUnlinked)
	return nil
}
