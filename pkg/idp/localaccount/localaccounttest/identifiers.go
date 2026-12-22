package localaccounttest

import (
	"context"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// IdentifierFixture 标识存储的契约要的东西: 被测的实现 (通常是应用自己的用户表), 与在它的表里建账号的办法。
type IdentifierFixture struct {
	Store localaccount.IdentifierStore
	// Seed 建一个账号: 用户名、邮箱 (空 = 没有这一种) 与邮箱是否已验证。用户名、邮箱在一个用例里不会重复。
	Seed func(ctx context.Context, username, email string, emailVerified bool) (account.UserID, error)
}

// RunIdentifierStore 标识存储 (IdentifierStore, 及可选的 UnverifiedEmailFinder) 的契约。factory 每个子测试调一次,
// 返回一张干净的表。
func RunIdentifierStore(t *testing.T, factory func(t *testing.T) IdentifierFixture) {
	t.Helper()
	run(t, identifierCases, func(t *testing.T, _ *Clock) IdentifierFixture { return factory(t) })
}

type identifierCase = storeCase[IdentifierFixture]

func findID(ctx context.Context, s localaccount.IdentifierStore, kind localaccount.IdentifierKind, v string) (account.UserID, bool, error) {
	id, _, found, err := s.FindByIdentifier(ctx, localaccount.Identifier{Kind: kind, Value: v})
	return id, found, err
}

var identifierCases = []identifierCase{
	{"按用户名找到; 没有的标识 found 为 false 且无错", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		id, err := f.Seed(ctx, "alice", "", false)
		if err != nil {
			return err
		}
		got, found, err := findID(ctx, f.Store, localaccount.IdentifierUsername, "alice")
		if err != nil || !found || got != id {
			return failf("按用户名应找到 %q, 得到 (%q, %v, %v)", id, got, found, err)
		}
		if _, found, err := findID(ctx, f.Store, localaccount.IdentifierUsername, "nobody"); err != nil || found {
			return failf("没有的用户名应为 (false, nil), 得到 (%v, %v)", found, err)
		}
		return nil
	}},
	{"交回的是存着的值: 换一种写法找得到人时, info.Value 仍是表里的那一个", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		const name, email = "peggy", "peggy@example.com"
		id, err := f.Seed(ctx, name, email, true)
		if err != nil {
			return err
		}
		for _, q := range []struct {
			kind   localaccount.IdentifierKind
			stored string
			asked  []string
		}{
			{localaccount.IdentifierUsername, name, []string{name, "PEGGY", "Peggy", "péggy", "peggy "}},
			{localaccount.IdentifierEmail, email, []string{email, "Peggy@example.com", "PEGGY@EXAMPLE.COM", "péggy@example.com", "peggy@example.com "}},
		} {
			for i, v := range q.asked {
				got, info, found, err := f.Store.FindByIdentifier(ctx, localaccount.Identifier{Kind: q.kind, Value: v})
				if err != nil || i == 0 && !found {
					return failf("找 %q: (%v, %v)", v, found, err)
				}
				// 别的写法找不找得到由应用的表定; 找到了就要交回存着的值
				if found && (got != id || info.Kind != q.kind || info.Value != q.stored || q.kind == localaccount.IdentifierEmail && !info.Verified) {
					return failf("找 %q 得到 (%q, %+v), 期望账号 %q 与存着的 %q (已验证): 把查询的写法填回去, 别人的信箱就成了这个账号的邮箱", v, got, info, id, q.stored)
				}
			}
		}
		return nil
	}},
	{"没验证过的邮箱不拿来找人", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		verified, err := f.Seed(ctx, "bob", "bob@example.com", true)
		if err != nil {
			return err
		}
		if _, err := f.Seed(ctx, "carol", "carol@example.com", false); err != nil {
			return err
		}
		if got, found, err := findID(ctx, f.Store, localaccount.IdentifierEmail, "bob@example.com"); err != nil || !found || got != verified {
			return failf("已验证的邮箱应找到 %q, 得到 (%q, %v, %v)", verified, got, found, err)
		}
		if _, found, err := findID(ctx, f.Store, localaccount.IdentifierEmail, "carol@example.com"); err != nil || found {
			return failf("没验证过的邮箱找到了人 (%v, %v): 找回、登录会落到一个没证明过拿得到这个地址的账号上", found, err)
		}
		return nil
	}},
	{"ListIdentifiers 列出种类、值与验证状态", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		id, err := f.Seed(ctx, "dave", "dave@example.com", false)
		if err != nil {
			return err
		}
		ids, err := f.Store.ListIdentifiers(ctx, id)
		if err != nil {
			return err
		}
		want := []localaccount.IdentifierInfo{
			{Kind: localaccount.IdentifierUsername, Value: "dave", Verified: true},
			{Kind: localaccount.IdentifierEmail, Value: "dave@example.com", Verified: false},
		}
		for _, w := range want {
			i := slices.IndexFunc(ids, func(x localaccount.IdentifierInfo) bool { return x.Kind == w.Kind })
			if i < 0 || ids[i].Value != w.Value || (w.Kind == localaccount.IdentifierEmail && ids[i].Verified != w.Verified) {
				return failf("ListIdentifiers 得到 %+v, 应含 %+v", ids, w)
			}
		}
		return nil
	}},
	{"ListIdentifiers 对空编号与不存在的账号返回空、无错", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		if _, err := f.Seed(ctx, "frank", "frank@example.com", true); err != nil {
			return err
		}
		for _, id := range []account.UserID{"", "no-such-account"} {
			if ids, err := f.Store.ListIdentifiers(ctx, id); err != nil || len(ids) != 0 {
				return failf("ListIdentifiers(%q) 应为 (空, nil), 得到 (%+v, %v): 登录名找不到人时库也调它一次", id, ids, err)
			}
		}
		return nil
	}},
	{"SaveIdentifier 记成已验证之后按邮箱找得到; 换了地址旧的找不到", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		id, err := f.Seed(ctx, "erin", "erin@example.com", false)
		if err != nil {
			return err
		}
		if err := f.Store.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "erin@example.com", Verified: true}); err != nil {
			return err
		}
		if got, found, err := findID(ctx, f.Store, localaccount.IdentifierEmail, "erin@example.com"); err != nil || !found || got != id {
			return failf("记成已验证之后应找得到: (%q, %v, %v)", got, found, err)
		}
		if err := f.Store.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "erin2@example.com", Verified: true}); err != nil {
			return err
		}
		if _, found, _ := findID(ctx, f.Store, localaccount.IdentifierEmail, "erin@example.com"); found {
			return failf("换了地址之后旧地址还找得到人")
		}
		if got, found, err := findID(ctx, f.Store, localaccount.IdentifierEmail, "erin2@example.com"); err != nil || !found || got != id {
			return failf("新地址应找得到: (%q, %v, %v)", got, found, err)
		}
		return nil
	}},
	{"SaveIdentifier 用户名撞了别人 → username_taken", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		if _, err := f.Seed(ctx, "frank", "", false); err != nil {
			return err
		}
		other, err := f.Seed(ctx, "grace", "", false)
		if err != nil {
			return err
		}
		err = f.Store.SaveIdentifier(ctx, other, localaccount.IdentifierInfo{Kind: localaccount.IdentifierUsername, Value: "frank", Verified: true})
		if localaccount.CodeOf(err) != localaccount.CodeUsernameTaken {
			return failf("撞了别人的用户名应报 username_taken, 得到 %v", err)
		}
		return nil
	}},
	{"UnverifiedEmailFinder (实现了时): 没验证的邮箱也找得到", func(ctx context.Context, f IdentifierFixture, _ *Clock) error {
		finder, ok := f.Store.(localaccount.UnverifiedEmailFinder)
		if !ok {
			return nil
		}
		id, err := f.Seed(ctx, "heidi", "heidi@example.com", false)
		if err != nil {
			return err
		}
		got, err := finder.FindUsersByUnverifiedEmail(ctx, "heidi@example.com")
		if err != nil || len(got) != 1 || got[0] != id {
			return failf("应找到 [%q], 得到 %v (%v)", id, got, err)
		}
		if none, err := finder.FindUsersByUnverifiedEmail(ctx, "nobody@example.com"); err != nil || len(none) != 0 {
			return failf("没有的地址应为空, 得到 %v (%v)", none, err)
		}
		return nil
	}},
}
