package recordssql_test

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/sqlschema"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// MySQL / TiDB 上一步做到一半断掉: 照 sqlschema 包说明的两种办法 (接着做、撤掉重来) 都走得通, 更早的步骤建的表里的数据还在。
func TestMigrations_做到一半断掉(t *testing.T) {
	steps := sqlstore.MySQL.Migrations(sqlstore.ComponentRecords)
	exec := func(t *testing.T, db *sql.DB, statements []string) {
		t.Helper()
		for i, st := range statements {
			if _, err := db.ExecContext(t.Context(), st); err != nil {
				t.Fatalf("第 %d 句: %v", i+1, err)
			}
		}
	}
	resume := func(t *testing.T, db *sql.DB, s sqlschema.Step, done int) { exec(t, db, s.Statements[done:]) }
	redo := func(t *testing.T, db *sql.DB, s sqlschema.Step, _ int) {
		for _, table := range s.CreatedTables() {
			exec(t, db, []string{"DROP TABLE IF EXISTS " + table})
		}
		exec(t, db, s.Statements)
	}
	for _, srv := range []dbtest.Server{dbtest.MySQL, dbtest.TiDB} {
		for name, recover := range map[string]func(*testing.T, *sql.DB, sqlschema.Step, int){"接着做": resume, "撤掉重来": redo} {
			t.Run(srv.Name+"/"+name, func(t *testing.T) {
				for i, step := range steps {
					// 断在第 done 句之后 (最后一句是登记版本)
					for done := 1; done < len(step.Statements); done++ {
						if srv == dbtest.TiDB && done != 2 && done != len(step.Statements)-1 {
							continue // TiDB 建表慢: 只断在中间一处与登记版本之前
						}
						db := dbtest.Scratch(t, srv)
						for _, earlier := range steps[:i] {
							exec(t, db, earlier.Statements)
						}
						if i > 0 {
							exec(t, db, []string{"INSERT INTO idp_pairwise_subs (client_id, sub, user_id, created_at) VALUES ('c', 's', 'u', 1)"})
						}
						exec(t, db, step.Statements[:done])
						if err := sqlstore.CheckSchema(t.Context(), db, sqlstore.MySQL, sqlstore.ComponentRecords); err == nil {
							t.Fatal("做到一半, 启动核对却通过了")
						}
						recover(t, db, step, done)
						for _, later := range steps[i+1:] {
							exec(t, db, later.Statements)
						}
						if err := sqlstore.CheckSchema(t.Context(), db, sqlstore.MySQL, sqlstore.ComponentRecords); err != nil {
							t.Errorf("第 %d 步断在第 %d 句之后: %v", step.Version, done, err)
						}
						if i > 0 && dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_pairwise_subs") != 1 {
							t.Errorf("第 %d 步断在第 %d 句之后: 更早的表里的数据丢了", step.Version, done)
						}
						r, err := sqlstore.NewRecords(db, sqlstore.MySQL)
						if err != nil {
							t.Fatal(err)
						}
						if err := r.InsertCode(t.Context(), &op.AuthCode{CodeHash: "h", ClientID: "c", UserID: "u", ExpiresAt: time.Now()}); err != nil {
							t.Errorf("第 %d 步断在第 %d 句之后: 用不了: %v", step.Version, done, err)
						}
						db.Close() // 几十个临时库各占一个连接池, 用完就关
					}
				}
			})
		}
	}
}

// 两种方言各走完全部步骤之后, 表、列与索引一一对应 (SQLite 分两步补上的, MySQL 直接在建表语句里)。
func TestMigrations_两种方言的列与索引相同(t *testing.T) {
	lite, my := backends[0].open(t), backends[1].open(t)
	query := func(db *sql.DB, q string) []string {
		rows, err := db.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var a, b, c string
			if err := rows.Scan(&a, &b, &c); err != nil {
				t.Fatal(err)
			}
			out = append(out, strings.ToLower(a+"."+b+"."+c))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	liteCols := query(lite, `SELECT m.name, c.name, '' FROM sqlite_master m JOIN pragma_table_info(m.name) c WHERE m.type = 'table' AND m.name LIKE 'idp_%'`)
	myCols := query(my, `SELECT table_name, column_name, '' FROM information_schema.columns WHERE table_schema = DATABASE()`)
	if !slices.Equal(liteCols, myCols) {
		t.Errorf("列不同:\n  sqlite %v\n  mysql  %v", liteCols, myCols)
	}
	// SQLite 列里写的 UNIQUE 是自动起名的索引 (sqlite_autoindex_……), 只比有名字的
	liteIdx := query(lite, `SELECT m.tbl_name, m.name, group_concat(i.name) FROM sqlite_master m JOIN pragma_index_info(m.name) i
		WHERE m.type = 'index' AND m.name LIKE 'idp_%' GROUP BY m.tbl_name, m.name`)
	myIdx := query(my, `SELECT table_name, index_name, GROUP_CONCAT(column_name ORDER BY seq_in_index) FROM information_schema.statistics
		WHERE table_schema = DATABASE() AND index_name LIKE 'idp%' AND non_unique = 1 GROUP BY table_name, index_name`)
	if !slices.Equal(liteIdx, myIdx) {
		t.Errorf("索引不同:\n  sqlite %v\n  mysql  %v", liteIdx, myIdx)
	}
	if len(liteCols) < 40 || len(liteIdx) < 6 {
		t.Errorf("装置不对: 只看到 %d 列、%d 个索引", len(liteCols), len(liteIdx))
	}
}

// 清理的每一条都用得上索引: 不必扫整张表 (每小时跑一次, 用过的 refresh 又留得久)。
func TestPurge_用得上索引(t *testing.T) {
	db := backends[0].open(t)
	for name, where := range map[string]string{
		"idp_auth_codes_expires":    "idp_auth_codes WHERE expires_at < 5 ORDER BY expires_at LIMIT 10",
		"idp_refresh_tokens_purge":  "idp_refresh_tokens WHERE family_started_at < 5 ORDER BY family_started_at LIMIT 10",
		"idp_refresh_tokens_purge ": "idp_refresh_tokens WHERE family_started_at IS NULL AND expires_at < 5 ORDER BY expires_at LIMIT 10",
	} {
		rows, err := db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN SELECT id FROM "+where)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(&plan, detail)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if !strings.Contains(plan.String(), "INDEX "+strings.TrimSpace(name)) || strings.Contains(plan.String(), "TEMP B-TREE") {
			t.Errorf("%s: %s", where, plan.String())
		}
	}
}
