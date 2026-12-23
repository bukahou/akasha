// store/sqlstore 按编号的建表步骤建表后的契约测试: 库带的三组契约 (storetest、optest、accounttest, 含并发)
// 在 SQLite、MySQL 8 (另一遍按匹配行计数)、TiDB 上各跑一遍; 另测版本核对、补登版本与 MySQL 上的列宽。
// (按旧的整段建表语句建表的 SQLite 契约在 sqlitestore 里, 不变。)
package recordssql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/account/accounttest"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/sqlschema"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/store/storetest"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// users 契约用例用的用户编号: 大写与小写的 UUID、带非 ASCII 字符与空格的串 —— 存储要逐字节原样存取。
var users = [3]account.UserID{
	"0F8FAD5B-D9CB-469F-A165-70867728950E",
	"7c9e6679-7425-40de-944b-e07fc1f90ae7",
	"成员 Ab_09",
}

type backend struct {
	name string
	d    sqlstore.Dialect
	open func(t *testing.T) *sql.DB
}

func migrated(t *testing.T, db *sql.DB, d sqlstore.Dialect) *sql.DB {
	t.Helper()
	if err := dbtest.ApplySteps(t.Context(), db, d.Migrations(sqlstore.ComponentRecords), d.Migrations(sqlstore.ComponentAccounts), d.Migrations(sqlstore.ComponentMCPAccess)); err != nil {
		t.Fatalf("建表: %v", err)
	}
	return db
}

func server(srv dbtest.Server, opts ...dbtest.ConnOption) func(t *testing.T) *sql.DB {
	return func(t *testing.T) *sql.DB { return migrated(t, dbtest.Scratch(t, srv, opts...), sqlstore.MySQL) }
}

var backends = []backend{
	{"sqlite", sqlstore.SQLite, func(t *testing.T) *sql.DB { return migrated(t, dbtest.SQLite(t), sqlstore.SQLite) }},
	{"mysql", sqlstore.MySQL, server(dbtest.MySQL)},
	{"mysql_found_rows", sqlstore.MySQL, server(dbtest.MySQL, dbtest.CountMatchedRows)},
	{"tidb", sqlstore.MySQL, server(dbtest.TiDB)},
}

func TestContracts(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			records, err := sqlstore.NewRecords(db, b.d)
			if err != nil {
				t.Fatal(err)
			}
			accounts, err := sqlstore.NewAccounts(db, b.d)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("records", func(t *testing.T) {
				newEnv := func(*testing.T) storetest.Env {
					return storetest.Env{Records: records, Tag: fmt.Sprintf("sql-%d", time.Now().UnixNano()), Users: users, ConsentByID: consentByID(db, "idp_consents")}
				}
				storetest.Run(t, newEnv)
				storetest.RunUserGrantEraser(t, newEnv)
				storetest.RunTombstones(t, newEnv)
			})
			t.Run("grants", func(t *testing.T) {
				newEnv := func(*testing.T) optest.Env {
					return optest.Env{Store: optest.NewStore(records), Tag: optest.UniqueTag("sql"), Users: [2]account.UserID{users[0], users[2]}}
				}
				optest.Run(t, newEnv)
				optest.RunClientExpirer(t, newEnv)
			})
			t.Run("mcp", func(t *testing.T) {
				mcp, err := sqlstore.NewMCPRecords(db, b.d)
				if err != nil {
					t.Fatal(err)
				}
				storetest.RunMCP(t, func(*testing.T) storetest.MCPEnv {
					return storetest.MCPEnv{Records: mcp, Tag: optest.UniqueTag("mcp"), Users: users, ConsentByID: consentByID(db, "idp_mcp_consents")}
				})
			})
			t.Run("accounts", func(t *testing.T) {
				newEnv := func(*testing.T) accounttest.Env {
					return accounttest.Env{Store: accounts, Tag: fmt.Sprintf("acct-%d", time.Now().UnixNano())}
				}
				accounttest.Run(t, newEnv)
				accounttest.RunEraser(t, newEnv)
			})
		})
	}
}

// consentByID 按行号读一条同意记录 (含已撤销的), 给契约测试看撤销之后的行。
func consentByID(db *sql.DB, table string) func(ctx context.Context, id int64) (*consent.Record, error) {
	return func(ctx context.Context, id int64) (*consent.Record, error) {
		var (
			rec     consent.Record
			userID  string
			created int64
			revoked sql.NullInt64
		)
		err := db.QueryRowContext(ctx, `SELECT id, user_id, client_id, resource, scope, created_at, revoked_at FROM `+table+` WHERE id = ?`, id).
			Scan(&rec.ID, &userID, &rec.ClientID, &rec.Resource, &rec.Scope, &created, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		rec.UserID, rec.CreatedAt = account.UserID(userID), time.Unix(created, 0).UTC()
		if revoked.Valid {
			at := time.Unix(revoked.Int64, 0).UTC()
			rec.RevokedAt = &at
		}
		return &rec, nil
	}
}

// 按旧的整段建表语句建好表的 SQLite 库: 版本核对不过 → 补登版本 → 通过; 只建了协议状态的表时, 核对账号的表不过。
func TestCheckSchema_补登版本(t *testing.T) {
	ctx := t.Context()
	db := dbtest.SQLite(t)
	if _, err := db.ExecContext(ctx, sqlstore.SQLite.RecordsSchema()); err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.SQLite, sqlstore.ComponentRecords); err == nil || errors.Is(err, sqlschema.ErrSchemaBehind) {
		t.Fatalf("还没有版本表: %v, 期望「读不了版本表」", err)
	}
	// 账号那一组还没建过表: 不交出补登的语句 (补登了的话核对照样通过, 第一次用才报错)
	if stmts, err := sqlstore.SQLite.AdoptExistingSchema(ctx, db, sqlstore.ComponentAccounts); err == nil || stmts != nil {
		t.Errorf("没建过表就要补登: (%q, %v), 期望报错", stmts, err)
	}
	stmts, err := sqlstore.SQLite.AdoptExistingSchema(ctx, db, sqlstore.ComponentRecords)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	steps := sqlstore.SQLite.Migrations(sqlstore.ComponentRecords)
	var behind *sqlschema.VersionError
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.SQLite, sqlstore.ComponentRecords); !errors.As(err, &behind) || behind.Have != 1 {
		t.Fatalf("补登之后 (还没执行第 2 步起): %v, 期望版本 1 不够", err)
	}
	if err := dbtest.ApplySteps(ctx, db, steps[1:]); err != nil {
		t.Fatalf("补登之后执行第 2 步起: %v", err)
	}
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.SQLite, sqlstore.ComponentRecords); err != nil {
		t.Fatalf("补登并执行之后的步骤之后: %v", err)
	}
	var ve *sqlschema.VersionError
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.SQLite, sqlstore.ComponentRecords, sqlstore.ComponentAccounts); !errors.As(err, &ve) ||
		ve.Component != "accounts" || ve.Have != 0 {
		t.Errorf("账号的表没建: %v, 期望 accounts 版本不够", err)
	}
	// 补登过的库不该再执行第 1 步: 再执行会撞表已存在
	if err := dbtest.ApplySteps(ctx, db, steps[:1]); err == nil {
		t.Error("已补登第 1 步的库又执行了第 1 步而没报错")
	}
}

func TestCheckSchema_MySQL(t *testing.T) {
	ctx := t.Context()
	db := dbtest.Scratch(t, dbtest.MySQL)
	if err := dbtest.ApplySteps(ctx, db, sqlstore.MySQL.Migrations(sqlstore.ComponentRecords)); err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.MySQL, sqlstore.ComponentRecords); err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.MySQL, sqlstore.ComponentRecords, sqlstore.ComponentAccounts); !errors.Is(err, sqlschema.ErrSchemaBehind) {
		t.Errorf("账号的表没建: %v", err)
	}
}

// MySQL 上的列宽 (严格模式下超长报错, 不截断): client_id 512、scope 255、用户编号 128 字节, 按 UTF-8 字节数;
// 名字 128 个字符。用户编号为空靠 CHECK (MySQL 执行, TiDB 默认不执行, 所以只在 MySQL 上测)。
func TestColumns_MySQL(t *testing.T) {
	ctx := t.Context()
	db := server(dbtest.MySQL)(t)
	r, err := sqlstore.NewRecords(db, sqlstore.MySQL)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	for name, c := range map[string]struct {
		clientID, scope string
		user            account.UserID
		ok              bool
	}{
		"client_id 512 字节":           {strings.Repeat("a", 512), "openid", users[0], true},
		"client_id 513 字节":           {strings.Repeat("a", 513), "openid", users[0], false},
		"client_id 171 个三字节字符 (513)": {strings.Repeat("あ", 171), "openid", users[0], false},
		"scope 256 字节":               {"c", strings.Repeat("s", 256), users[0], false},
		"用户编号 128 字节":                {"c", "openid", account.UserID(strings.Repeat("u", 128)), true},
		"用户编号 129 字节":                {"c", "openid", account.UserID(strings.Repeat("u", 129)), false},
		"用户编号为空":                     {"c", "openid", "", false},
	} {
		err := r.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque(name), ClientID: c.clientID, UserID: c.user,
			RedirectURI: "https://app.example.test/cb", Scope: c.scope, PKCEChallenge: "c", ExpiresAt: later})
		if (err == nil) != c.ok {
			t.Errorf("%s: 登记的结果 %v, 期望成功 = %v", name, err, c.ok)
		}
	}
	if err := r.RecordPairwiseSub(ctx, strings.Repeat("a", 513), "sub", users[0]); err == nil {
		t.Error("pairwise 映射: 513 字节的 client_id 登记成功了 (不能用会吞掉截断错误的 INSERT IGNORE)")
	}
	a, err := sqlstore.NewAccounts(db, sqlstore.MySQL)
	if err != nil {
		t.Fatal(err)
	}
	create := func(subject, name string) error {
		u := &account.User{InternalID: account.DeriveInternalID("p", subject), Name: name, Enabled: true}
		return a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: subject})
	}
	if err := create("han-128", strings.Repeat("汉", 128)); err != nil {
		t.Errorf("128 个汉字的名字建号失败: %v", err)
	}
	if err := create("han-129", strings.Repeat("汉", 129)); err == nil {
		t.Error("129 个字符的名字建号成功了")
	}
}

// SetEnabled 在各后端上: 设成已经是的那个值 (同一秒里连设两次、建号之后马上设成可用) 不报「没有这个账号」 ——
// MySQL / TiDB 默认按「实际改变的行数」回报, 一列都没变时是 0 行; 没有的编号照样报 ErrNoSuchUser。
func TestAccounts_SetEnabled(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			a, err := sqlstore.NewAccounts(b.open(t), b.d)
			if err != nil {
				t.Fatal(err)
			}
			subject := fmt.Sprintf("set-enabled-%d", time.Now().UnixNano())
			u := &account.User{InternalID: account.DeriveInternalID("p", subject), Name: "n", Enabled: true}
			if err := a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: subject}); err != nil {
				t.Fatal(err)
			}
			if err := a.SetEnabled(ctx, u.ID, true); err != nil {
				t.Fatalf("建号之后马上设成可用: %v", err)
			}
			for i := range 5 {
				for _, enabled := range []bool{false, false, true, true} {
					if err := a.SetEnabled(ctx, u.ID, enabled); err != nil {
						t.Fatalf("第 %d 轮 SetEnabled(%v): %v", i, enabled, err)
					}
					got, err := a.GetUserByID(ctx, u.ID)
					if err != nil || got == nil || got.Enabled != enabled {
						t.Fatalf("SetEnabled(%v) 之后读到 %+v (%v)", enabled, got, err)
					}
				}
			}
			if err := a.SetEnabled(ctx, "no-such-user", false); !errors.Is(err, sqlstore.ErrNoSuchUser) {
				t.Fatalf("没有的编号: %v", err)
			}
		})
	}
}
