package localaccountsql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
)

// 可能动很多行的写分批做、每批独立提交: 做到一半出错时, 之前几批已经生效, 重跑接着做完。

const manyRows = 2500

// insertMany 用几条多行的 INSERT 写进 n 行 (第 i 行的值由 row 给)。
func insertMany(t *testing.T, db *sql.DB, into string, n int, row func(i int) []any) {
	t.Helper()
	const chunk = 100
	for start := 0; start < n; start += chunk {
		var values []string
		var args []any
		for i := start; i < min(n, start+chunk); i++ {
			r := row(i)
			values = append(values, "("+strings.TrimSuffix(strings.Repeat("?, ", len(r)), ", ")+")")
			args = append(args, r...)
		}
		if _, err := db.ExecContext(t.Context(), "INSERT INTO "+into+" VALUES "+strings.Join(values, ", "), args...); err != nil {
			t.Fatal(err)
		}
	}
}

func countRows(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// failOn 让 table 上碰到 cond 这一行的 op (DELETE / UPDATE) 报错, 交回撤掉它的函数。TiDB 没有触发器。
func failOn(t *testing.T, db *sql.DB, d sqlstore.Dialect, op, table, cond string) (remove func()) {
	t.Helper()
	create := fmt.Sprintf("CREATE TRIGGER stop_here BEFORE %s ON %s FOR EACH ROW BEGIN IF OLD.%s THEN SIGNAL SQLSTATE '45000'; END IF; END", op, table, cond)
	if d.Name() == "sqlite" {
		create = fmt.Sprintf("CREATE TRIGGER stop_here BEFORE %s ON %s FOR EACH ROW WHEN OLD.%s BEGIN SELECT RAISE(ABORT, 'stop'); END", op, table, cond)
	}
	if _, err := db.ExecContext(t.Context(), create); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := db.ExecContext(context.Background(), "DROP TRIGGER stop_here"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPurge_分批(t *testing.T) {
	at := localaccounttest.Base
	for _, b := range []backend{backends[0], backends[1], backends[4]} {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			for _, p := range []struct {
				into  string
				row   func(i int, sec int64) []any
				purge func(ctx context.Context, before time.Time) (int64, error)
			}{
				{"idp_local_flows (flow_key, value, nonce, expires_at)", func(i int, sec int64) []any { return []any{fmt.Sprint("k", i), []byte("v"), "n", sec} }, s.PurgeFlows},
				{"idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from)", func(i int, sec int64) []any { return []any{"account", fmt.Sprint("k", i), 1, sec, sec} }, s.PurgeCounters},
				{"idp_local_codes (purpose, subject, id, code_hash, expires_at)", func(i int, sec int64) []any {
					return []any{"p", fmt.Sprint("s", i), fmt.Sprint("i", i), []byte("h"), sec}
				}, s.PurgeCodes},
				{"idp_local_epochs (epoch_key, epoch)", func(i int, sec int64) []any { return []any{fmt.Sprint("u", i), sec} }, s.PurgeEpochs},
				{"idp_local_sessions (id, user_id, refresh_hash, created_at, last_active_at, expires_at)", func(i int, sec int64) []any {
					return []any{fmt.Sprint("i", i), "u", []byte(fmt.Sprint("h", i)), sec, sec, sec}
				}, s.PurgeSessions},
			} {
				table, _, _ := strings.Cut(p.into, " ")
				insertMany(t, db, p.into, manyRows+3, func(i int) []any {
					return p.row(i, at.Unix()+int64(i)) // 每行晚一秒; 最后 3 行不早于截止时刻
				})
				if n, err := p.purge(t.Context(), at.Add(manyRows*time.Second)); err != nil || n != manyRows {
					t.Errorf("%s: 删了 %d 行 (%v), 期望 %d", table, n, err, manyRows)
				}
				if left := countRows(t, db, "SELECT COUNT(*) FROM "+table); left != 3 {
					t.Errorf("%s: 还剩 %d 行, 期望 3", table, left)
				}
			}
		})
	}
}

func TestPurge_做到一半出错(t *testing.T) {
	at := localaccounttest.Base
	for _, b := range backends[:2] {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			insertMany(t, db, "idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from)", manyRows, func(i int) []any {
				return []any{"account", fmt.Sprint("k", i), 1, at.Unix(), at.Unix() + int64(i)}
			})
			remove := failOn(t, db, b.d, "DELETE", "idp_local_counters", fmt.Sprintf("decay_from = %d", at.Unix()+manyRows-1))
			before := at.Add(time.Hour)
			if n, err := s.PurgeCounters(t.Context(), before); err == nil || n != 2000 {
				t.Fatalf("最后一批碰到出错的那一行: 交回 %d 行 (%v), 期望前两批的 2000 与错误", n, err)
			}
			if left := countRows(t, db, "SELECT COUNT(*) FROM idp_local_counters"); left != manyRows-2000 {
				t.Fatalf("还剩 %d 行: 前两批应已各自提交", left)
			}
			remove()
			if n, err := s.PurgeCounters(t.Context(), before); err != nil || n != manyRows-2000 {
				t.Fatalf("重跑: (%d, %v)", n, err)
			}
		})
	}
}

// 登出所有人: 几批各自提交, 中途出错时交回已吊销的条数, 重跑接着做; 新建立的不动。
func TestRevokeSessionsCreatedBefore_分批(t *testing.T) {
	at := localaccounttest.Base
	insert := func(t *testing.T, db *sql.DB) {
		insertMany(t, db, "idp_local_sessions (id, user_id, refresh_hash, created_at, last_active_at, expires_at)", manyRows, func(i int) []any {
			created := at.Unix()
			if i%10 == 0 {
				created += 60 // 每十条里有一条是界限之后建立的
			}
			return []any{fmt.Sprintf("s%05d", i), fmt.Sprint("u", i%7), []byte(fmt.Sprint("h", i)), created, created, at.Unix() + 3600}
		})
	}
	const older = manyRows - manyRows/10
	revoked := "SELECT COUNT(*) FROM idp_local_sessions WHERE revoked = 1"
	for _, b := range []backend{backends[0], backends[1], backends[4]} {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			insert(t, db)
			done := 0
			if b.name != "tidb" {
				remove := failOn(t, db, b.d, "UPDATE", "idp_local_sessions", "id = 's02401'")
				n, err := s.RevokeSessionsCreatedBefore(t.Context(), at.Add(time.Second))
				if err == nil || n != 1800 || countRows(t, db, revoked) != 1800 {
					t.Fatalf("第三批出错: 交回 %d 条 (%v)、库里 %d 条, 期望前两批的 1800", n, err, countRows(t, db, revoked))
				}
				remove()
				done = n
			}
			if n, err := s.RevokeSessionsCreatedBefore(t.Context(), at.Add(time.Second)); err != nil || n != older-done || countRows(t, db, revoked) != older {
				t.Fatalf("(重)跑: 吊销 %d 条 (%v), 库里 %d 条, 期望共 %d", n, err, countRows(t, db, revoked), older)
			}
		})
	}
}

// 真的驱动报的死锁 (1213) 认得出、重来一次: 两个事务反着次序锁两行, 数据库选中一个牺牲者; 存储的写撞上时不把错误交给调用方。
// 只在 MySQL 上做: TiDB 一次锁一批键, 这样摆不出让存储当牺牲者的次序 (它报的是同一个错误号)。
func TestWrite_死锁重来一次(t *testing.T) {
	for _, b := range backends[1:2] {
		t.Run(b.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			db := b.open(t)
			s := fresh(t, db, b.d, nil)
			at := localaccounttest.Base
			for _, key := range []string{"a", "b"} {
				if _, err := s.BumpCounter(ctx, localaccount.CounterLoginAccount, key, at, localaccount.CounterDecay{}); err != nil {
					t.Fatal(err)
				}
			}
			victims := 0
			for range 6 {
				// 对手: 先锁 b、再锁 a, 另外多写几行让自己更「重」(InnoDB 选改得少的当牺牲者)
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.ExecContext(ctx, "UPDATE idp_local_counters SET first_fail_at = first_fail_at + 1 WHERE dimension = 'account' AND counter_key = 'b'"); err != nil {
					t.Fatal(err)
				}
				for i := range 20 {
					if _, err := tx.ExecContext(ctx, "INSERT INTO idp_local_epochs (epoch_key, epoch) VALUES (?, 1) ON DUPLICATE KEY UPDATE epoch = epoch + 1", fmt.Sprint("weight", i)); err != nil {
						t.Fatal(err)
					}
				}
				done := make(chan error, 1)
				go func() { done <- lockBoth(ctx, s) }()
				time.Sleep(200 * time.Millisecond) // 等存储那边锁上 a、等在 b 上
				_, err = tx.ExecContext(ctx, "UPDATE idp_local_counters SET first_fail_at = first_fail_at + 1 WHERE dimension = 'account' AND counter_key = 'a'")
				var me *mysql.MySQLError
				if errors.As(err, &me) && me.Number == 1213 {
					victims++ // 对手自己被选中了: 这一轮不算
					_ = tx.Rollback()
				} else if err != nil {
					t.Fatal(err)
				} else if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatalf("存储的写撞上死锁, 把错误交给了调用方: %v", err)
				}
			}
			if victims == 6 {
				t.Error("六轮都是对手被选中, 这条测试没有测到存储被选中的情形")
			}
		})
	}
}

// lockBoth 存储的一条写, 按 a、b 的次序锁两行 (清理按 decay_from 排序, 两行同一个起点时按主键)。
func lockBoth(ctx context.Context, s *sqlstore.Store) error {
	_, err := s.PurgeCounters(ctx, localaccounttest.Base.Add(time.Hour))
	if err != nil {
		return err
	}
	for _, key := range []string{"a", "b"} {
		if _, err := s.BumpCounter(ctx, localaccount.CounterLoginAccount, key, localaccounttest.Base, localaccount.CounterDecay{}); err != nil {
			return err
		}
	}
	return nil
}
