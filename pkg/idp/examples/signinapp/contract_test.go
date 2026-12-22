package signinapp_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/account/accounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 两个适配层各跑各的契约: 第三方账号的 (account.Store) 跑 accounttest; 本地账号的跑标识存储的契约, 与
// 「本地注册入口只看得见本地账号」(RunLocalView, 两种账号放一张表的应用必跑)。

// newTable 一张干净的用户表 (临时 SQLite, 迁移跑完)。
func newTable(t *testing.T) *signinapp.UserTable {
	t.Helper()
	db := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(context.Background(), db, signinapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	return signinapp.NewUserTable(db, nil)
}

func TestSocialAccounts_账号存储契约(t *testing.T) {
	accounttest.Run(t, func(t *testing.T) accounttest.Env {
		return accounttest.Env{Store: newTable(t).Social(), Tag: "t" + rand.Text()[:8], ReportsInternalIDTaken: true, NoUsernames: true}
	})
}

func TestSocialAccounts_停用与删除契约(t *testing.T) {
	accounttest.RunEraser(t, func(t *testing.T) accounttest.Env {
		return accounttest.Env{Store: newTable(t).Social(), Tag: "t" + rand.Text()[:8], NoUsernames: true}
	})
}

func TestLocalUsers_标识存储契约(t *testing.T) {
	localaccounttest.RunIdentifierStore(t, func(t *testing.T) localaccounttest.IdentifierFixture {
		local := newTable(t).Local()
		return localaccounttest.IdentifierFixture{Store: local, Seed: seedLocal(local)}
	})
}

func TestLocalUsers_只看本地账号(t *testing.T) {
	localaccounttest.RunLocalView(t, func(t *testing.T) localaccounttest.LocalViewFixture {
		table := newTable(t)
		local, seedThirdParty := table.Local(), seedSocial(table.Social())
		return localaccounttest.LocalViewFixture{
			Users: local, Identifiers: local, SeedLocal: seedLocal(local),
			// 这个应用的第三方账号没有用户名: 契约给的用户名不用
			SeedThirdParty: func(ctx context.Context, _, email string, verified bool) (account.UserID, error) {
				return seedThirdParty(ctx, email, verified)
			},
		}
	})
}

// 反过来: 交给第三方登录入口的适配层看不见本地账号 (按编号读不到, 用户名不算被占)。对照: 第三方账号读得到。
func TestSocialAccounts_只看第三方账号(t *testing.T) {
	ctx := context.Background()
	table := newTable(t)
	social := table.Social()
	local, err := seedLocal(table.Local())(ctx, "olga", "olga@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := social.GetUserByID(ctx, local); err != nil || u != nil {
		t.Fatalf("本地账号应读不到 (nil, nil), 得到 (%+v, %v)", u, err)
	}
	if taken, err := social.ExistsUsername(ctx, "olga"); err != nil || taken {
		t.Fatalf("本地账号的用户名不算第三方账号占着, 得到 (%v, %v)", taken, err)
	}
	other, err := seedSocial(social)(ctx, "pia@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := social.GetUserByID(ctx, other); err != nil || u == nil || u.ID != other {
		t.Fatalf("对照: 第三方账号应读得到, 得到 (%+v, %v)", u, err)
	}
}

// 审批状态只有第三方账号有, 也是表结构管的: 带审批状态的本地账号插不进去。对照: 同一行不带审批状态插得进去。
func TestUserTable_本地账号没有审批状态(t *testing.T) {
	ta := newTestApp(t)
	insert := func(id string, approval any) error {
		_, err := ta.db.ExecContext(context.Background(), `INSERT INTO app_users (id, kind, username, approval, created_at) VALUES (?, 'local', ?, ?, 0)`,
			id, id, approval)
		return err
	}
	if err := insert("rosa", nil); err != nil {
		t.Fatalf("对照: 不带审批状态的本地账号应插得进去: %v", err)
	}
	for _, approval := range []string{"pending", "approved"} {
		if err := insert("rosa-"+approval, approval); err == nil {
			t.Errorf("审批状态是 %q 的本地账号插进去了, 期望被表约束拒绝", approval)
		}
	}
}

// 第三方账号没有用户名是表结构管的: 交来带用户名的建号报错 (不悄悄丢掉用户名), 什么都不留; 不带用户名的照常建, 建多少个都不相撞。
func TestSocialAccounts_带用户名的建号被表约束拒绝(t *testing.T) {
	ctx := context.Background()
	table := newTable(t)
	social := table.Social()
	const upstream = "https://upstream.example.test"
	named := &account.User{InternalID: account.DeriveInternalID(upstream, "quinn"), Username: "quinn", Email: "quinn@example.com", Enabled: true}
	err := social.CreateUserWithIdentity(ctx, named, &account.FederatedIdentity{Provider: upstream, Subject: "quinn"})
	if err == nil || errors.Is(err, account.ErrInternalIDTaken) {
		t.Fatalf("带用户名的第三方账号应被表约束拒绝, 得到 %v", err)
	}
	if fi, err := social.GetIdentity(ctx, upstream, "quinn"); err != nil || fi != nil {
		t.Fatalf("被拒绝的建号留下了上游身份 (%+v, %v)", fi, err)
	}
	for _, email := range []string{"quinn@example.com", "quinn@example.org"} {
		if _, err := seedSocial(social)(ctx, email, true); err != nil {
			t.Fatalf("对照: 不带用户名的 %s 应建得出: %v", email, err)
		}
	}
}

func seedLocal(local *signinapp.LocalUsers) func(context.Context, string, string, bool) (account.UserID, error) {
	return func(ctx context.Context, username, email string, verified bool) (account.UserID, error) {
		return local.CreateLocalUser(ctx, localaccount.NewLocalUser{Username: username, Email: email, EmailVerified: verified})
	}
}

// seedSocial 第三方登录入口建号的那条路 (account.Store.CreateUserWithIdentity)。
func seedSocial(social *signinapp.SocialAccounts) func(context.Context, string, bool) (account.UserID, error) {
	return func(ctx context.Context, email string, verified bool) (account.UserID, error) {
		subject := "upstream-" + rand.Text()
		u := &account.User{InternalID: account.DeriveInternalID("https://upstream.example.test", subject),
			Email: email, EmailVerified: verified, Enabled: true}
		fi := &account.FederatedIdentity{Provider: "https://upstream.example.test", Subject: subject, Email: email}
		if err := social.CreateUserWithIdentity(ctx, u, fi); err != nil {
			return "", err
		}
		return u.ID, nil
	}
}
