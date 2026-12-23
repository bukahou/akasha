// Package dbtest 测试里开库的唯一一处: SQLite 的临时文件库、MySQL 8 与 TiDB 上本次测试独占的临时库;
// 另有按顺序执行编号建表步骤 (sqlschema.Step) 的小工具。只给测试用。
//
// MySQL 与 TiDB 的连接串取自环境变量 IDP_TEST_MYSQL_DSN、IDP_TEST_TIDB_DSN (账号要能建库、删库; 连接串里的库名不用)。
// 规则同根模块的带库测试:
//   - go test -short: 跳过
//   - 否则必须配置, 没配就失败 (跳过在结果里看起来和通过一样, 流水线上没配好库就等于这些测试从来没跑过)
//
// 每个临时库名以 akasha_scratch_ 开头, 测试结束时整个删掉。
package dbtest

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 连接串所在的环境变量。
const (
	MySQLEnv = "IDP_TEST_MYSQL_DSN"
	TiDBEnv  = "IDP_TEST_TIDB_DSN"
)

// Server 一种要连真实服务的数据库。
type Server struct {
	// Name 用在子测试名里
	Name string
	// Env 连接串所在的环境变量
	Env string
}

var (
	MySQL = Server{Name: "mysql", Env: MySQLEnv}
	TiDB  = Server{Name: "tidb", Env: TiDBEnv}
)

// ConnOption 改连接的设置 (用驱动自己的 Config, 不拼连接串)。
type ConnOption func(*mysql.Config)

// TimeZone 连接的会话时区 (time_zone)。
func TimeZone(tz string) ConnOption {
	return func(c *mysql.Config) {
		if c.Params == nil {
			c.Params = map[string]string{}
		}
		c.Params["time_zone"] = "'" + tz + "'"
	}
}

// CountMatchedRows UPDATE 的受影响行数按「匹配到的行数」算 (驱动的 clientFoundRows), 而不是默认的「实际改变的行数」。
// 验证依赖受影响行数的代码不依赖这个连接参数。
func CountMatchedRows(c *mysql.Config) { c.ClientFoundRows = true }

var scratchSeq atomic.Int64

// Scratch 在 srv 上新建一个本次测试独占的空库并连上它 (用 opts 改连接设置), 测试结束时删掉整个库。
func Scratch(t testing.TB, srv Server, opts ...ConnOption) *sql.DB {
	t.Helper()
	cfg := requireConfig(t, srv)
	// 库名由测试自己生成 (只含字母、数字、下划线), 不来自任何输入
	name := fmt.Sprintf("akasha_scratch_idp_%d_%d", time.Now().UnixNano(), scratchSeq.Add(1))
	admin := openConfig(t, cfg)
	if _, err := admin.ExecContext(context.Background(), "CREATE DATABASE `"+name+"` DEFAULT CHARACTER SET utf8mb4"); err != nil {
		t.Fatalf("%s: 新建临时库失败 (%s 的账号要能建库): %v", srv.Name, srv.Env, err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS `"+name+"`"); err != nil {
			t.Errorf("%s: 删除临时库 %s 失败: %v", srv.Name, name, err)
		}
	})
	scratch := cfg.Clone()
	scratch.DBName = name
	for _, o := range opts {
		o(scratch)
	}
	return openConfig(t, scratch)
}

// SQLite 一个临时文件库 (与示例应用相同的连接设置)。
func SQLite(t testing.TB) *sql.DB {
	t.Helper()
	db, err := sqlitedb.Open(context.Background(), filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// ApplySteps 按顺序执行这些步骤的每一项 (空库上建表用)。
func ApplySteps(ctx context.Context, db *sql.DB, steps ...[]sqlschema.Step) error {
	for _, group := range steps {
		for _, s := range group {
			for i, st := range s.Statements {
				if _, err := db.ExecContext(ctx, st); err != nil {
					return fmt.Errorf("%s 第 %d 步第 %d 项: %w", s.Component, s.Version, i+1, err)
				}
			}
		}
	}
	return nil
}

func requireConfig(t testing.TB, srv Server) *mysql.Config {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: 跳过需要数据库的测试")
	}
	dsn, ok := os.LookupEnv(srv.Env)
	if !ok || dsn == "" {
		t.Fatalf("未设置 %s。需要数据库的测试不能静默跳过: 设置它, 或用 go test -short 只跑不需要数据库的测试", srv.Env)
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("%s 解析不了: %v", srv.Env, err)
	}
	cfg.DBName = ""
	return cfg
}

func openConfig(t testing.TB, cfg *mysql.Config) *sql.DB {
	t.Helper()
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatalf("连接设置不合法: %v", err)
	}
	db := sql.OpenDB(connector)
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("数据库不可达: %v", err)
	}
	return db
}
