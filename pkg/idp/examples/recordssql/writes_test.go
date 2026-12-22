package recordssql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// 写库的几种做法在真实数据库上的样子: 清理分批、不同用户的写互不死锁、被选成死锁的牺牲者时重来。

const manyRows = 2500

func records(t *testing.T, db *sql.DB, d sqlstore.Dialect) *sqlstore.Records {
	t.Helper()
	r, err := sqlstore.NewRecords(db, d)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const (
	codeCols    = "idp_auth_codes (code_hash, client_id, user_id, redirect_uri, scope, pkce_challenge, expires_at)"
	refreshCols = "idp_refresh_tokens (token_hash, user_id, client_id, scope, expires_at, family_started_at)"
)

func TestPurge_分批(t *testing.T) {
	at := time.Unix(1700000000, 0)
	for _, b := range []backend{backends[0], backends[1], backends[3]} {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			r := records(t, db, b.d)
			// 每行晚一秒; 各有 3 行不早于截止时刻
			dbtest.InsertMany(t, db, codeCols, manyRows+3, func(i int) []any {
				return []any{fmt.Sprint("c", i), "c", "u", "", "", "", at.Unix() + int64(i)}
			})
			dbtest.InsertMany(t, db, refreshCols, manyRows+3, func(i int) []any {
				return []any{fmt.Sprint("dated", i), "u", "c", "", 0, at.Unix() + int64(i)}
			})
			dbtest.InsertMany(t, db, refreshCols, manyRows+3, func(i int) []any {
				return []any{fmt.Sprint("undated", i), "u", "c", "", at.Unix() + int64(i), nil}
			})
			before := at.Add(manyRows * time.Second)
			cutoffs := op.PurgeCutoffs{CodesExpired: before, RefreshFamiliesStarted: before, UndatedRefreshesExpired: before}
			done := 0
			if b.name != "tidb" { // TiDB 没有触发器, 摆不出做到一半出错
				remove := dbtest.FailOn(t, db, b.d.Name(), "DELETE", "idp_refresh_tokens", fmt.Sprintf("family_started_at = %d", at.Unix()+manyRows-1))
				codes, refreshes, err := r.PurgeExpired(t.Context(), cutoffs)
				if err == nil || codes != manyRows || refreshes != 2000 {
					t.Fatalf("第三批碰到出错的那一行: %d 与 %d (%v), 期望授权码删完、refresh 前两批的 2000 与错误", codes, refreshes, err)
				}
				if left := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_refresh_tokens"); left != 2*(manyRows+3)-2000 {
					t.Fatalf("还剩 %d 行: 前两批应已各自提交", left)
				}
				remove()
				done = 2000
			}
			codes, refreshes, err := r.PurgeExpired(t.Context(), cutoffs)
			if err != nil || refreshes != int64(2*manyRows-done) || (done == 0) != (codes == manyRows) {
				t.Errorf("(重)跑: %d 与 %d (%v)", codes, refreshes, err)
			}
			for table, want := range map[string]int{"idp_auth_codes": 3, "idp_refresh_tokens": 6} {
				if left := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM "+table); left != want {
					t.Errorf("%s 还剩 %d 行, 期望 %d", table, left, want)
				}
			}
		})
	}
}

// 许多人各自兑换、续期、撤销、注销, 互不相干, 没有一个报错: 只锁动到的行, 不锁行与行之间的间隔 (可重复读的间隙锁会让
// 不同用户的撤销也互相死锁), 几处锁表的先后又都一样。
func TestWrites_各人的续期撤销注销互不死锁(t *testing.T) {
	for _, b := range []backend{backends[1], backends[3]} {
		t.Run(b.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			db := b.open(t)
			db.SetMaxOpenConns(40)
			db.SetMaxIdleConns(40)
			r := records(t, db, b.d)
			const workers, rounds = 24, 20
			errs := make(chan error, workers*rounds*8)
			report := func(what string, err error) {
				if err != nil {
					errs <- fmt.Errorf("%s: %w", what, err)
				}
			}
			var wg sync.WaitGroup
			for w := range workers {
				wg.Go(func() {
					user := account.UserID(fmt.Sprint("u", w))
					for i := range rounds {
						now, later := time.Now(), time.Now().Add(time.Hour)
						code, first := op.HashOpaque(fmt.Sprintf("c-%d-%d", w, i)), op.HashOpaque(fmt.Sprintf("n-%d-%d", w, i))
						rt := func(hash string) *op.RefreshToken {
							return &op.RefreshToken{TokenHash: hash, FamilyID: code, UserID: user, ClientID: "c", ExpiresAt: later, FamilyStartedAt: &now}
						}
						report("登记授权码", r.InsertCode(ctx, &op.AuthCode{CodeHash: code, ClientID: "c", UserID: user, ExpiresAt: later}))
						_, err := r.ExchangeCode(ctx, code, now, rt(first))
						report("兑换", err)
						_, err = r.RotateRefresh(ctx, first, now, rt(first+"2"))
						report("续期", err)
						report("记下同意", r.Insert(ctx, &consent.Record{UserID: user, ClientID: "c"}))
						_, err = r.ExpireGrant(ctx, user, "c", "", now)
						report("作废授权", err)
						_, err = r.RevokeActive(ctx, user, "c", "", now)
						report("撤销同意", err)
						if i%3 == 0 {
							report("注销", r.EraseUserGrants(ctx, user))
						}
						_, err = r.RevokeFamily(ctx, code)
						report("吊销整组", err)
					}
				})
			}
			wg.Wait()
			close(errs)
			seen := map[string]int{}
			for err := range errs {
				seen[err.Error()]++
			}
			for msg, n := range seen {
				t.Errorf("%d 次: %s", n, msg)
			}
		})
	}
}

// 真的驱动报的死锁 (1213): 两个事务反着次序锁两行, 数据库选中一个牺牲者; 存储的写撞上时整个事务重来, 不把错误交给调用方,
// 而且事务里的几步一步不少。只在 MySQL 上做: TiDB 摆不出让存储当牺牲者的次序 (它报的是同一个错误号)。
func TestWrite_死锁重来一次(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	db := backends[1].open(t)
	r := records(t, db, sqlstore.MySQL)
	later := time.Now().Add(time.Hour)
	storeWasVictim := 0
	for round := range 6 {
		code := op.HashOpaque(fmt.Sprint("code", round))
		user := account.UserID(fmt.Sprint("u", round))
		if err := r.InsertCode(ctx, &op.AuthCode{CodeHash: code, ClientID: "c", UserID: user, ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		if err := optest.SeedRefresh(ctx, r, &op.RefreshToken{TokenHash: fmt.Sprint("r", round), FamilyID: "f", UserID: user, ClientID: "c", ExpiresAt: later}); err != nil {
			t.Fatal(err)
		}
		// 对手: 先锁 refresh、再锁授权码 (与存储相反), 另外多写几行让自己更「重」(InnoDB 选改得少的当牺牲者)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE idp_refresh_tokens SET scope = 'x' WHERE token_hash = ?", fmt.Sprint("r", round)); err != nil {
			t.Fatal(err)
		}
		for i := range 20 {
			if _, err := tx.ExecContext(ctx, "INSERT INTO idp_consents (user_id, client_id, created_at) VALUES ('weight', ?, 1)", fmt.Sprint(i)); err != nil {
				t.Fatal(err)
			}
		}
		type outcome struct {
			n   int64
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			n, err := r.ExpireGrant(ctx, user, "c", "", time.Now())
			done <- outcome{n, err}
		}()
		time.Sleep(200 * time.Millisecond) // 等存储那边锁上授权码、等在 refresh 上
		_, err = tx.ExecContext(ctx, "UPDATE idp_auth_codes SET scope = 'x' WHERE code_hash = ?", code)
		var me *mysql.MySQLError
		switch {
		case errors.As(err, &me) && me.Number == 1213: // 对手自己被选中了: 这一轮不算
			_ = tx.Rollback()
		case err != nil:
			t.Fatal(err)
		default:
			storeWasVictim++
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if got := <-done; got.err != nil || got.n != 1 {
			t.Fatalf("撞上死锁的撤销: 作废了 %d 张 (%v), 期望 1 张、不报错", got.n, got.err)
		}
		if ac, err := r.FindCode(ctx, code); err != nil || ac.ExpiresAt.After(time.Now()) {
			t.Errorf("重来之后授权码没作废: %+v (%v)", ac, err)
		}
	}
	if storeWasVictim == 0 {
		t.Error("每一轮都是对手被选中, 这条测试没有测到存储被选中的情形")
	}
}
