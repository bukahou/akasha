package signinapp_test

import (
	"context"
	"crypto/rand"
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
		return accounttest.Env{Store: newTable(t).Social(), Tag: "t" + rand.Text()[:8], ReportsInternalIDTaken: true}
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
		local := table.Local()
		return localaccounttest.LocalViewFixture{
			Users: local, Identifiers: local, SeedLocal: seedLocal(local), SeedThirdParty: seedSocial(table.Social()),
		}
	})
}

// 反过来: 交给第三方登录入口的适配层看不见本地账号 (按编号读不到, 用户名不算被占)。对照: 第三方账号读得到、用户名算被占。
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
	other, err := seedSocial(social)(ctx, "pia", "pia@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := social.GetUserByID(ctx, other); err != nil || u == nil || u.ID != other {
		t.Fatalf("对照: 第三方账号应读得到, 得到 (%+v, %v)", u, err)
	}
	if taken, err := social.ExistsUsername(ctx, "pia"); err != nil || !taken {
		t.Fatalf("对照: 第三方账号的用户名算被占, 得到 (%v, %v)", taken, err)
	}
}

func seedLocal(local *signinapp.LocalUsers) func(context.Context, string, string, bool) (account.UserID, error) {
	return func(ctx context.Context, username, email string, verified bool) (account.UserID, error) {
		return local.CreateLocalUser(ctx, localaccount.NewLocalUser{Username: username, Email: email, EmailVerified: verified})
	}
}

// seedSocial 第三方登录入口建号的那条路 (account.Store.CreateUserWithIdentity)。
func seedSocial(social *signinapp.SocialAccounts) func(context.Context, string, string, bool) (account.UserID, error) {
	return func(ctx context.Context, username, email string, verified bool) (account.UserID, error) {
		subject := "upstream-" + rand.Text()
		u := &account.User{InternalID: account.DeriveInternalID("https://upstream.example.test", subject),
			Username: username, Email: email, EmailVerified: verified, Enabled: true}
		fi := &account.FederatedIdentity{Provider: "https://upstream.example.test", Subject: subject, Email: email}
		if err := social.CreateUserWithIdentity(ctx, u, fi); err != nil {
			return "", err
		}
		return u.ID, nil
	}
}
