package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// 登录方式的规则: 一个上游身份只属于一个账号 (不合并); 最后一种登录方式不能去掉。
// 规则只在这里写一次: 只用账号模块的应用 (经 localaccount) 与内置 Engine 的应用都调它们。
//
// 一个账号的登录方式 = 它的上游身份关联 (IdentityLinker 列出的) + 本地凭据 (口令; 第二阶段的 passkey)。
// 只能当第二因素的东西 (TOTP、恢复码) 不算: 去掉最后一种第一因素之后, 它们登不进去。

// ErrLastSignInMethod 要去掉的是账号仅剩的一种登录方式。
var ErrLastSignInMethod = errors.New("这是账号仅剩的一种登录方式, 不能去掉")

// ErrIdentityNotLinked 要解绑的上游身份没有绑在这个账号上 (身份键与上游编号对不上任何一条: 常见于把上游名当成身份键传进来)。
var ErrIdentityNotLinked = errors.New("这个账号没有绑这个上游身份")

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
// 已属于别的账号 → ErrIdentityTaken (不合并)。先按 (provider, subject) 查归属 (库自己守门), 存储的唯一约束兜底:
// 两个请求同时给同一个账号绑同一个身份时, 后到的一方撞约束, 重查一次, 已属于本账号就算成功。
func LinkIdentity(ctx context.Context, linker IdentityLinker, userID UserID, fi FederatedIdentity) (added bool, err error) {
	if userID == "" || fi.Provider == "" || fi.Subject == "" {
		return false, errors.New("绑定上游身份要带用户编号、上游名与上游编号")
	}
	owner := func() (UserID, error) {
		got, err := linker.GetIdentity(ctx, fi.Provider, fi.Subject)
		if err != nil {
			return "", fmt.Errorf("查上游身份的归属: %w", err)
		}
		if got == nil {
			return "", nil
		}
		return got.UserID, nil
	}
	switch who, err := owner(); {
	case err != nil:
		return false, err
	case who == userID:
		return false, nil
	case who != "":
		return false, ErrIdentityTaken
	}
	fi.UserID = userID
	if err := linker.AddIdentity(ctx, userID, fi); err != nil {
		if errors.Is(err, ErrIdentityTaken) {
			if who, qerr := owner(); qerr == nil && who == userID {
				return false, nil
			}
			return false, ErrIdentityTaken
		}
		return false, fmt.Errorf("写入上游身份: %w", err)
	}
	return true, nil
}

// LocalMethods 数账号的本地第一因素凭据有几条 (有口令算 1)。去掉一种登录方式之后要重数一遍, 所以交函数不交数。
type LocalMethods func(ctx context.Context) (int, error)

// UnlinkIdentity 解绑账号的一个上游身份 (provider 是身份键, 与 ListIdentities 列出的 Provider 相同)。没绑在这个账号上 →
// ErrIdentityNotLinked (不当成功: 传错了键的调用方会以为解绑了); 解绑之后一种登录方式都不剩 → ErrLastSignInMethod。
// 这两种都什么都不动。
//
// 「数一遍再删」不是原子的 (口令与上游身份常在两张表、两个存储): 删完再数一遍, 一种都不剩 (同时有别的请求去掉了另一种)
// 或数不了时把它加回去, 回 ErrLastSignInMethod —— 并发地去掉最后两种, 至少一种留下。
func UnlinkIdentity(ctx context.Context, linker IdentityLinker, userID UserID, provider, subject string, local LocalMethods) error {
	n, err := local(ctx)
	if err != nil {
		return fmt.Errorf("数本地凭据: %w", err)
	}
	count, ids, err := CountSignInMethods(ctx, linker, userID, n)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ids, func(fi FederatedIdentity) bool { return fi.Provider == provider && fi.Subject == subject })
	if i < 0 {
		return ErrIdentityNotLinked
	}
	if err := count.CheckRemoval(1); err != nil {
		return err
	}
	if err := linker.RemoveIdentity(ctx, userID, provider, subject); err != nil {
		return fmt.Errorf("删除上游身份: %w", err)
	}
	if left, err := remainingMethods(ctx, linker, userID, local); err == nil && left > 0 {
		return nil
	}
	if err := linker.AddIdentity(ctx, userID, ids[i]); err != nil {
		return fmt.Errorf("%w (加回刚删的上游身份也失败了: %w)", ErrLastSignInMethod, err)
	}
	return ErrLastSignInMethod
}

// remainingMethods 重数一遍账号的登录方式。
func remainingMethods(ctx context.Context, linker IdentityLinker, userID UserID, local LocalMethods) (int, error) {
	n, err := local(ctx)
	if err != nil {
		return 0, err
	}
	c, _, err := CountSignInMethods(ctx, linker, userID, n)
	return c.Total(), err
}
