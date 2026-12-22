package localaccounttest

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// LocalViewFixture 「本地账号模块只看得见本地账号」的契约要的东西: 应用交给本模块的两样读取, 与在同一张用户表里建
// 两种账号的办法。本模块不认识上游身份: 读得到第三方账号, 凭设定码设口令就能给它设上一个口令。
type LocalViewFixture struct {
	// Users、Identifiers 应用交给 localaccount.Config 的那两样 (通常是同一个类型的两组方法)。Identifiers 另实现了
	// localaccount.UnverifiedEmailFinder 时, 那一样读取也查
	Users       localaccount.UserReader
	Identifiers localaccount.IdentifierStore
	// SeedLocal 建一个本地账号: 用户名、邮箱 (空 = 没有这一种) 与邮箱是否已验证。
	SeedLocal func(ctx context.Context, username, email string, emailVerified bool) (account.UserID, error)
	// SeedThirdParty 在同一张表里建一个经第三方登录建的账号 (应用的第三方登录入口建号的那条路): 用户名 (第三方账号没有
	// 用户名的应用忽略它)、邮箱与上游说的「邮箱已验证」。
	SeedThirdParty func(ctx context.Context, username, email string, emailVerified bool) (account.UserID, error)
}

// RunLocalView 本地账号模块只看得见本地账号: 第三方账号读不到 (GetLocalUser 为 nil)、按邮箱与用户名找不到、
// 列不出标识, 按没验证的邮箱 (UnverifiedEmailFinder, 实现了时) 也找不到; 同一个邮箱另有一个第三方账号时, 按邮箱找到的是
// 本地那个。factory 每个子测试调一次, 返回一张干净的表。
func RunLocalView(t *testing.T, factory func(t *testing.T) LocalViewFixture) {
	t.Helper()
	run(t, localViewCases, func(t *testing.T, _ *Clock) LocalViewFixture { return factory(t) })
}

type localViewCase = storeCase[LocalViewFixture]

var localViewCases = []localViewCase{
	{"本地账号读得到、按邮箱与用户名找得到 (对照)", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		id, err := f.SeedLocal(ctx, "alice", "alice@example.com", true)
		if err != nil {
			return err
		}
		if u, err := f.Users.GetLocalUser(ctx, id); err != nil || u == nil || u.ID != id {
			return failf("本地账号应读得到 %q, 得到 (%+v, %v)", id, u, err)
		}
		for _, x := range []localaccount.Identifier{{Kind: localaccount.IdentifierEmail, Value: "alice@example.com"}, {Kind: localaccount.IdentifierUsername, Value: "alice"}} {
			if got, found, err := findID(ctx, f.Identifiers, x.Kind, x.Value); err != nil || !found || got != id {
				return failf("按 %s 应找到本地账号 %q, 得到 (%q, %v, %v)", x.Kind, id, got, found, err)
			}
		}
		return nil
	}},
	{"第三方账号读不到", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		id, err := f.SeedThirdParty(ctx, "bob", "bob@example.com", true)
		if err != nil {
			return err
		}
		if u, err := f.Users.GetLocalUser(ctx, id); err != nil || u != nil {
			return failf("第三方账号应读不到 (nil, nil), 得到 (%+v, %v): 设定码会给它设口令", u, err)
		}
		return nil
	}},
	{"第三方账号按邮箱与用户名都找不到", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		if _, err := f.SeedThirdParty(ctx, "carol", "carol@example.com", true); err != nil {
			return err
		}
		for _, x := range []localaccount.Identifier{{Kind: localaccount.IdentifierEmail, Value: "carol@example.com"}, {Kind: localaccount.IdentifierUsername, Value: "carol"}} {
			if got, found, err := findID(ctx, f.Identifiers, x.Kind, x.Value); err != nil || found {
				return failf("按 %s 找到了第三方账号 (%q, %v, %v): 口令登录与找回会落到它上面", x.Kind, got, found, err)
			}
		}
		return nil
	}},
	{"第三方账号列不出标识", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		id, err := f.SeedThirdParty(ctx, "dave", "dave@example.com", true)
		if err != nil {
			return err
		}
		if ids, err := f.Identifiers.ListIdentifiers(ctx, id); err != nil || len(ids) != 0 {
			return failf("第三方账号的标识应为空、无错, 得到 (%+v, %v)", ids, err)
		}
		return nil
	}},
	{"同一个邮箱各有一个账号: 按邮箱找到的是本地那个", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		if _, err := f.SeedThirdParty(ctx, "erin-social", "erin@example.com", true); err != nil {
			return err
		}
		local, err := f.SeedLocal(ctx, "erin", "erin@example.com", true)
		if err != nil {
			return err
		}
		if got, found, err := findID(ctx, f.Identifiers, localaccount.IdentifierEmail, "erin@example.com"); err != nil || !found || got != local {
			return failf("按邮箱应找到本地账号 %q, 得到 (%q, %v, %v): 第三方账号的同一个邮箱不该挤掉本地账号", local, got, found, err)
		}
		return nil
	}},
	{"UnverifiedEmailFinder (实现了时): 找不到第三方账号 (上游说邮箱已验证)", unverifiedEmailMissesThirdParty(true)},
	{"UnverifiedEmailFinder (实现了时): 找不到第三方账号 (上游没说邮箱已验证)", unverifiedEmailMissesThirdParty(false)},
	{"UnverifiedEmailFinder (实现了时): 同一个没验证的邮箱各有一个账号, 找到的只有本地那个", func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		finder, ok := f.Identifiers.(localaccount.UnverifiedEmailFinder)
		if !ok {
			return nil
		}
		if _, err := f.SeedThirdParty(ctx, "grace-social", "grace@example.com", false); err != nil {
			return err
		}
		local, err := f.SeedLocal(ctx, "grace", "grace@example.com", false)
		if err != nil {
			return err
		}
		if got, err := finder.FindUsersByUnverifiedEmail(ctx, "grace@example.com"); err != nil || len(got) != 1 || got[0] != local {
			return failf("应只找到本地账号 [%q], 得到 %v (%v): 发到这个地址的邀请只认恰好一个账号, 多一个就设不上口令", local, got, err)
		}
		return nil
	}},
}

// unverifiedEmailMissesThirdParty 按没验证的邮箱找人找不到第三方账号, 不管上游说没说这个邮箱已验证。
func unverifiedEmailMissesThirdParty(verified bool) func(context.Context, LocalViewFixture, *Clock) error {
	return func(ctx context.Context, f LocalViewFixture, _ *Clock) error {
		finder, ok := f.Identifiers.(localaccount.UnverifiedEmailFinder)
		if !ok {
			return nil
		}
		if _, err := f.SeedThirdParty(ctx, "frank", "frank@example.com", verified); err != nil {
			return err
		}
		if got, err := finder.FindUsersByUnverifiedEmail(ctx, "frank@example.com"); err != nil || len(got) != 0 {
			return failf("按没验证的邮箱找到了第三方账号 %v (%v)", got, err)
		}
		return nil
	}
}
