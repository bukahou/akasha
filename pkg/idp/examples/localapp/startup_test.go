package localapp_test

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
	"github.com/bukahou/akasha/pkg/idp/examples/localapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 迁移没跑全 (库的表结构版本不够) 时拒绝启动; 第一个管理员的初始口令过不了口令策略时同样拒绝启动。
func TestLocalApp_启动时的核对(t *testing.T) {
	ctx := context.Background()
	base := func(db *sql.DB) localapp.Config {
		return localapp.Config{BaseURL: "http://127.0.0.1", DB: db, Secret: []byte("an example root secret, 32+ bytes long"),
			Admin: localapp.BootstrapAdmin{Username: "root", Password: adminInitial}, Logger: slog.New(slog.DiscardHandler)}
	}
	partial := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(ctx, partial, localapp.Migrations()[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := localapp.New(ctx, base(partial)); err == nil {
		t.Fatal("表结构版本不够时应拒绝启动")
	}
	full := dbtest.SQLite(t)
	if err := sqlitedb.Migrate(ctx, full, localapp.Migrations()); err != nil {
		t.Fatal(err)
	}
	weak := base(full)
	weak.Admin.Password = "password"
	if _, err := localapp.New(ctx, weak); err == nil {
		t.Fatal("初始口令在常用口令表里时应拒绝启动")
	}
	if _, err := localapp.New(ctx, base(full)); err != nil {
		t.Fatalf("对照: 迁移跑全、口令合规时能启动: %v", err)
	}
}
