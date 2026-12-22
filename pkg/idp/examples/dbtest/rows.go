package dbtest

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// InsertMany 用几条多行的 INSERT 写进 n 行: into 是 "表 (列, ……)", 第 i 行的值由 row 给。
func InsertMany(t testing.TB, db *sql.DB, into string, n int, row func(i int) []any) {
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
		if _, err := db.ExecContext(context.Background(), "INSERT INTO "+into+" VALUES "+strings.Join(values, ", "), args...); err != nil {
			t.Fatal(err)
		}
	}
}

// CountRows 一条 SELECT COUNT(*) 的结果。
func CountRows(t testing.TB, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// FailOn 让 table 上碰到 cond 这一行的 op (DELETE / UPDATE) 报错, 交回撤掉它的函数。dialect 是方言的名字 ("sqlite"、"mysql");
// TiDB 没有触发器。
func FailOn(t testing.TB, db *sql.DB, dialect, op, table, cond string) (remove func()) {
	t.Helper()
	create := fmt.Sprintf("CREATE TRIGGER stop_here BEFORE %s ON %s FOR EACH ROW BEGIN IF OLD.%s THEN SIGNAL SQLSTATE '45000'; END IF; END", op, table, cond)
	if dialect == "sqlite" {
		create = fmt.Sprintf("CREATE TRIGGER stop_here BEFORE %s ON %s FOR EACH ROW WHEN OLD.%s BEGIN SELECT RAISE(ABORT, 'stop'); END", op, table, cond)
	}
	if _, err := db.ExecContext(context.Background(), create); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := db.ExecContext(context.Background(), "DROP TRIGGER stop_here"); err != nil {
			t.Fatal(err)
		}
	}
}
