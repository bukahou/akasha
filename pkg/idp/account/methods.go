package account

import (
	"context"
	"errors"
	"fmt"
)

// 登录方式的规则: 一个上游身份只属于一个账号 (不合并); 最后一种登录方式不能去掉。
// 规则只在这里写一次: 只用账号模块的应用 (经 localaccount) 与内置 Engine 的应用都调它们。
//
// 一个账号的登录方式 = 它的上游身份关联 (IdentityLinker 列出的) + 本地凭据 (口令; 第二阶段的 passkey)。
// 只能当第二因素的东西 (TOTP、恢复码) 不算: 去掉最后一种第一因素之后, 它们登不进去。

// ErrLastSignInMethod 要去掉的是账号仅剩的一种登录方式。
var ErrLastSignInMethod = errors.New("这是账号仅剩的一种登录方式, 不能去掉")

// SignInMethodCount 一个账号此刻有几种登录方式。
type SignInMethodCount struct {
	// Upstreams 上游身份关联的条数
	Upstreams int
	// Local 本地的第一因素凭据的条数 (有口令算 1)
	Local int
}

// Total 合计。
func (c SignInMethodCount) Total() int { return c.Upstreams + c.Local }

// CheckRemoval 去掉其中 n 种之后还剩至少一种, 否则 ErrLastSignInMethod。
func (c SignInMethodCount) CheckRemoval(n int) error {
	if n <= 0 {
		return nil
	}
	if c.Total()-n < 1 {
		return ErrLastSignInMethod
	}
	return nil
}

// Removable 每一种是否都能单独去掉 (去掉它之后还有别的)。
func (c SignInMethodCount) Removable() bool { return c.CheckRemoval(1) == nil }

// CountSignInMethods 按存储里的上游身份关联与调用方给的本地凭据条数, 数出一个账号的登录方式。
// linker 为 nil = 这个应用不管上游身份 (只算本地的)。
func CountSignInMethods(ctx context.Context, linker IdentityLinker, userID UserID, local int) (SignInMethodCount, []FederatedIdentity, error) {
	c := SignInMethodCount{Local: local}
	if linker == nil {
		return c, nil, nil
	}
	ids, err := linker.ListIdentities(ctx, userID)
	if err != nil {
		return c, nil, fmt.Errorf("列出上游身份: %w", err)
	}
	c.Upstreams = len(ids)
	return c, ids, nil
}

// LinkIdentity 给账号绑一个上游身份。已属于这个账号 → 成功, added 为 false (幂等, 什么都不写);
// 已属于别的账号 → ErrIdentityTaken (不合并, 由存储的 (provider, subject) 唯一约束兜底)。
//
// 两个请求同时给同一个账号绑同一个身份时, 后到的一方撞唯一约束: 重查一次, 已属于本账号就算成功。
func LinkIdentity(ctx context.Context, linker IdentityLinker, userID UserID, fi FederatedIdentity) (added bool, err error) {
	if userID == "" || fi.Provider == "" || fi.Subject == "" {
		return false, errors.New("绑定上游身份要带用户编号、上游名与上游编号")
	}
	owned := func() (bool, error) {
		ids, err := linker.ListIdentities(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("列出上游身份: %w", err)
		}
		return hasIdentity(ids, fi.Provider, fi.Subject), nil
	}
	if mine, err := owned(); err != nil || mine {
		return false, err
	}
	fi.UserID = userID
	if err := linker.AddIdentity(ctx, userID, fi); err != nil {
		if errors.Is(err, ErrIdentityTaken) {
			if mine, qerr := owned(); qerr == nil && mine {
				return false, nil
			}
			return false, ErrIdentityTaken
		}
		return false, fmt.Errorf("写入上游身份: %w", err)
	}
	return true, nil
}

// UnlinkIdentity 解绑账号的一个上游身份。local 是账号的本地第一因素凭据条数 (口令算 1)。
// 本来就没绑 → 成功, removed 为 false; 解绑之后一种登录方式都不剩 → ErrLastSignInMethod, 什么都不动。
//
// 「数一遍再删」不是原子的: 同一个账号同时解绑最后两种时可能都通过。要严格的保证, 存储的删除得带条件。
func UnlinkIdentity(ctx context.Context, linker IdentityLinker, userID UserID, provider, subject string, local int) (removed bool, err error) {
	count, ids, err := CountSignInMethods(ctx, linker, userID, local)
	if err != nil {
		return false, err
	}
	if !hasIdentity(ids, provider, subject) {
		return false, nil
	}
	if err := count.CheckRemoval(1); err != nil {
		return false, err
	}
	if err := linker.RemoveIdentity(ctx, userID, provider, subject); err != nil {
		return false, fmt.Errorf("删除上游身份: %w", err)
	}
	return true, nil
}

func hasIdentity(ids []FederatedIdentity, provider, subject string) bool {
	for _, fi := range ids {
		if fi.Provider == provider && fi.Subject == subject {
			return true
		}
	}
	return false
}
