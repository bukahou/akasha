package idp

import (
	"context"
	"errors"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// LinkedUpstreams userID 绑着的上游身份 (给「登录方式」页; Provider 是身份键)。没开 (Config.Identities) → ErrNotConfigured。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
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

// UnlinkUpstream 已登录的 who 解绑一个上游身份。identityKey 是身份键 (OIDCUpstream.IdentityKey, 与 LinkedUpstreams 列出的
// Provider 相同), 不是 BeginLink 收的上游名。要近期认证 (不够回 ErrReauthenticate)。没绑在这个账号上 (含把上游名当成身份键)
// → ErrUpstreamNotLinked; 去掉之后一个上游身份都不剩 → ErrLastSignInMethod (规则在 account.UnlinkIdentity)。这两种都什么都不动。
// 解绑了发 identity.unlinked。
//
// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
func (e *Engine) UnlinkUpstream(ctx context.Context, who Authenticated, identityKey, subject string) error {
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
	err := account.UnlinkIdentity(ctx, a.identities, who.UserID, identityKey, subject)
	switch {
	case errors.Is(err, account.ErrLastSignInMethod):
		return err
	case errors.Is(err, account.ErrIdentityNotLinked):
		return fmt.Errorf("%w: 身份键 %q 下没有这个上游编号 (UnlinkUpstream 收身份键, 不是上游名)", err, identityKey)
	case err != nil:
		return fmt.Errorf("解绑上游身份: %w", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.IdentityUnlinked, UserID: who.UserID, Provider: identityKey})
	return nil
}
