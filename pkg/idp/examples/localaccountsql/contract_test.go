// localaccount/sqlstore 在 SQLite、MySQL 8、TiDB 上的契约测试: 库带的契约 (localaccounttest, 含并发、秒精度、
// 过期不轮换、删除会话) 原样跑一遍; MySQL 另有两遍: 连接的会话时区是 +09:00、UPDATE 的受影响行数按匹配到的行算。
// 另测契约之外、这个实现自己的边界 (版本核对、超长的键、时刻的存法、设备信息的截断)。
package localaccountsql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/sqlschema"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// backend 一种被测的库: 打开一个按本包的步骤建好表的空库。
type backend struct {
	name string
	d    sqlstore.Dialect
	open func(t *testing.T) *sql.DB
}

func migrated(t *testing.T, db *sql.DB, d sqlstore.Dialect) *sql.DB {
	t.Helper()
	if err := dbtest.ApplySteps(t.Context(), db, d.Migrations()); err != nil {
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
	{"mysql_time_zone_+09:00", sqlstore.MySQL, func(t *testing.T) *sql.DB {
		db := server(dbtest.MySQL, dbtest.TimeZone("+09:00"))(t)
		var tz string
		if err := db.QueryRowContext(t.Context(), "SELECT @@session.time_zone").Scan(&tz); err != nil || tz != "+09:00" {
			t.Fatalf("连接的会话时区是 %q (%v), 期望 +09:00: 这一遍没有测到非 UTC 的连接", tz, err)
		}
		return db
	}},
	{"mysql_found_rows", sqlstore.MySQL, server(dbtest.MySQL, dbtest.CountMatchedRows)},
	{"tidb", sqlstore.MySQL, server(dbtest.TiDB)},
}

var tables = []string{"idp_local_passwords", "idp_local_flows", "idp_local_counters", "idp_local_codes", "idp_local_sessions", "idp_local_epochs"}

// fresh 清空本包的表, 交回一个用 clock 的存储 (契约要求每个子测试一个干净的存储)。
func fresh(t *testing.T, db *sql.DB, d sqlstore.Dialect, clock *localaccounttest.Clock) *sqlstore.Store {
	t.Helper()
	for _, table := range tables {
		if _, err := db.ExecContext(t.Context(), "DELETE FROM "+table); err != nil {
			t.Fatal(err)
		}
	}
	var opts []sqlstore.Option
	if clock != nil {
		opts = append(opts, sqlstore.WithClock(clock.Now))
	}
	s, err := sqlstore.NewStore(db, d, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var seededUsers atomic.Int64

func TestContracts(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			t.Run("counters", func(t *testing.T) {
				localaccounttest.RunCounterStore(t, func(t *testing.T) localaccount.CounterStore { return fresh(t, db, b.d, nil) })
				localaccounttest.AssertKeysDistinct(t, fresh(t, db, b.d, nil), "Alice", "alice")
			})
			t.Run("codes", func(t *testing.T) {
				localaccounttest.RunCodeStore(t, func(t *testing.T) localaccount.CodeStore { return fresh(t, db, b.d, nil) })
			})
			t.Run("flows", func(t *testing.T) {
				localaccounttest.RunFlowStore(t, func(t *testing.T, c *localaccounttest.Clock) localaccount.FlowStore { return fresh(t, db, b.d, c) })
			})
			t.Run("sessions", func(t *testing.T) {
				localaccounttest.RunSessionStore(t, func(t *testing.T, c *localaccounttest.Clock) localaccount.SessionStore {
					return fresh(t, db, b.d, c)
				})
			})
			t.Run("epochs", func(t *testing.T) {
				localaccounttest.RunEpochStore(t, func(t *testing.T) localaccount.EpochStore { return fresh(t, db, b.d, nil) })
			})
			t.Run("passwords", func(t *testing.T) {
				localaccounttest.RunPasswordStore(t, func(t *testing.T) localaccounttest.PasswordFixture {
					return localaccounttest.PasswordFixture{Store: fresh(t, db, b.d, nil), Seed: func(context.Context) (account.UserID, error) {
						return account.UserID(fmt.Sprintf("成员-%d", seededUsers.Add(1))), nil
					}}
				})
			})
		})
	}
}

// 版本核对: 空库 (没有版本表) 报「读不了」, 建完表通过, 少登记一步报「版本不够」。
func TestCheckSchema(t *testing.T) {
	for _, b := range backends[:2] {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			var empty *sql.DB
			if b.d.Name() == "sqlite" {
				empty = dbtest.SQLite(t)
			} else {
				empty = dbtest.Scratch(t, dbtest.MySQL)
			}
			err := sqlstore.CheckSchema(ctx, empty, b.d)
			if err == nil || errors.Is(err, sqlschema.ErrSchemaBehind) {
				t.Fatalf("空库: %v, 期望「读不了版本表」(不是版本不够)", err)
			}
			if err := dbtest.ApplySteps(ctx, empty, b.d.Migrations()); err != nil {
				t.Fatal(err)
			}
			if err := sqlstore.CheckSchema(ctx, empty, b.d); err != nil {
				t.Fatalf("建完表: %v", err)
			}
			if _, err := empty.ExecContext(ctx, "DELETE FROM idp_schema_versions WHERE component = 'localaccount' AND version = 1"); err != nil {
				t.Fatal(err)
			}
			var ve *sqlschema.VersionError
			if err := sqlstore.CheckSchema(ctx, empty, b.d); !errors.As(err, &ve) || ve.Have != 0 || ve.Want != 1 || ve.Component != sqlstore.Component {
				t.Errorf("少登记一步: %v, 期望 localaccount 版本 0 < 1", err)
			}
		})
	}
}

// 超长的计数键换成摘要存: 照样按原文分桶 (两个只差最后一个字节的长键是两个计数)。
func TestCounters_超长的键(t *testing.T) {
	for _, b := range backends[:2] {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			s := fresh(t, b.open(t), b.d, nil)
			long := strings.Repeat("あ", 200) // 600 字节
			for _, k := range []string{long + "a", long + "a", long + "b"} {
				if _, err := s.BumpCounter(ctx, localaccount.CounterLoginAccount, k, localaccounttest.Base, localaccount.CounterDecay{}); err != nil {
					t.Fatal(err)
				}
			}
			a, _ := s.PeekCounter(ctx, localaccount.CounterLoginAccount, long+"a")
			bb, _ := s.PeekCounter(ctx, localaccount.CounterLoginAccount, long+"b")
			if a.Count != 2 || bb.Count != 1 {
				t.Errorf("长键的计数 a=%d b=%d, 期望 2 与 1", a.Count, bb.Count)
			}
			if err := s.ResetCounter(ctx, localaccount.CounterLoginAccount, long+"a"); err != nil {
				t.Fatal(err)
			}
			if a, _ := s.PeekCounter(ctx, localaccount.CounterLoginAccount, long+"a"); a.Count != 0 {
				t.Error("长键清不掉")
			}
		})
	}
}

// 时刻存成整数秒、不受连接时区影响; 纪元向上取整; 设备描述超长时截到列宽 (不切开字符)。
func TestStorage_存法(t *testing.T) {
	for _, b := range []backend{backends[0], backends[2]} {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			at := time.Date(2030, 5, 6, 7, 8, 9, 900_000_000, time.FixedZone("UTC+9", 9*3600))
			if _, err := s.IssueCode(ctx, localaccount.CodeRecord{Purpose: "register", Subject: "a@example.com", ExpiresAt: at}, make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
			var sec int64
			if err := db.QueryRowContext(ctx, "SELECT expires_at FROM idp_local_codes").Scan(&sec); err != nil || sec != at.Unix() {
				t.Errorf("过期时刻存成 %d (%v), 期望 Unix 秒 %d (舍去不足一秒的部分)", sec, err, at.Unix())
			}
			if err := s.AdvanceEpoch(ctx, "u1", at); err != nil {
				t.Fatal(err)
			}
			if e, _, _ := s.LoadEpoch(ctx, "u1"); e.Unix() != at.Unix()+1 || e.Location() != time.UTC {
				t.Errorf("纪元 %v, 期望向上取整到 %d (UTC)", e, at.Unix()+1)
			}
			desc := strings.Repeat("設", 400) // 1200 字节
			rec, err := s.CreateSession(ctx, localaccount.SessionRecord{UserID: "u1", CreatedAt: at, LastActiveAt: at, ExpiresAt: at.Add(time.Hour),
				Device: localaccount.Device{Description: desc}}, localaccount.RefreshHashes{Token: make([]byte, 32)})
			if err != nil {
				t.Fatalf("设备描述超长时建会话失败: %v", err)
			}
			if got := rec.Device.Description; len(got) != 1023 || !strings.HasPrefix(desc, got) {
				t.Errorf("截断之后 %d 字节, 期望 1023 (不切开三字节的字符)", len(got))
			}
		})
	}
}

// 设口令时没有旧口令: 哈希为空的行 (应用搬数据时带进来的) 也算没有口令; 写不进去而又没有口令时报错, 不当成「已经有口令」。
func TestPasswords_没有旧口令(t *testing.T) {
	for _, b := range backends {
		if b.name == "mysql_time_zone_+09:00" {
			continue
		}
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			if _, err := db.ExecContext(ctx, "INSERT INTO idp_local_passwords (user_id, password_hash) VALUES (?, '')", "u1"); err != nil {
				t.Fatal(err)
			}
			want := localaccount.PasswordRecord{Hash: "first", MustChange: true, ChangedAt: localaccounttest.Base}
			if ok, err := s.SavePassword(ctx, "u1", "", want); err != nil || !ok {
				t.Fatalf("哈希为空的行算没有口令, 应写成: (%v, %v)", ok, err)
			}
			if got, err := s.LoadPassword(ctx, "u1"); err != nil || got != want {
				t.Fatalf("写进去的是 %+v (%v), 期望 %+v", got, err, want)
			}
			tooLong := localaccount.PasswordRecord{Hash: strings.Repeat("x", 256)}
			if ok, err := s.SavePassword(ctx, "u2", "", tooLong); err == nil || ok {
				t.Fatalf("超过列宽、又没有口令: 应报错, 得到 (%v, %v)", ok, err)
			}
			if got, err := s.LoadPassword(ctx, "u2"); err != nil || got.Hash != "" {
				t.Fatalf("报了错却写进去了: %+v (%v)", got, err)
			}
		})
	}
}
