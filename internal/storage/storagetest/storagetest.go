// Package storagetest 需要真实数据库的测试从这里开库, 只给测试用。
//
// 连接串取自环境变量 AKASHA_TEST_DB_DSN。单独一个变量而不是复用
// AKASHA_DB_DSN: 测试会往库里写数据, 跑它必须是有意识的动作,
// 不该因为终端里恰好加载了开发配置就发生。
//
// 规则:
//   - go test -short: 跳过 (本机只想快速跑纯单元测试时用)
//   - 否则必须配置 AKASHA_TEST_DB_DSN, 没配就失败。跳过在结果里看起来和
//     通过一样, 流水线上没配好库就等于这些测试从来没跑过
//
// 连接串里的那个库本身不用: 测试只在自己新建的临时库里读写 (表结构由程序里的迁移建出, 不要求共用的库
// 先升级到程序要的版本)。用 Open 的包共用一个临时库 (本进程第一次用到时新建并迁移到最新, TestMain 结束时删掉),
// 所以测试写入的行仍要带自己独有的标记; 要整张表归自己的, 用 OpenMigratedScratchDatabase。
package storagetest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
)

// DSNEnv 测试数据库连接串所在的环境变量。
const DSNEnv = "AKASHA_TEST_DB_DSN"

// Main 用 Open 的包在 TestMain 里调它 (os.Exit(storagetest.Main(m))): 跑完全部测试, 再删掉共用的临时库。
func Main(m *testing.M) int {
	shared.owned = true
	code := m.Run()
	if err := shared.drop(); err != nil {
		fmt.Fprintf(os.Stderr, "删除测试共用的临时库失败: %v\n", err)
		return max(code, 1)
	}
	return code
}

// shared 本进程的测试共用的临时库。
var shared sharedDatabase

type sharedDatabase struct {
	// owned 本包的 TestMain 接手了删库 (见 Main)
	owned bool

	once  sync.Once
	dsn   string // 空 = 没用到过, 或没建成
	admin string // 不带库名的连接串
	name  string
	err   error
}

// open 第一次用到时新建并迁移到最新, 交回它的连接串。
func (s *sharedDatabase) open(ctx context.Context, dsn string) (string, error) {
	s.once.Do(func() {
		if s.admin, s.name, s.dsn, s.err = createDatabase(ctx, dsn); s.err != nil {
			return
		}
		s.err = withConnection(s.dsn, func(db *gorm.DB) error {
			_, err := storage.MigrateUp(ctx, db)
			return err
		})
	})
	return s.dsn, s.err
}

func (s *sharedDatabase) drop() error {
	if s.name == "" {
		return nil
	}
	return dropDatabase(s.admin, s.name)
}

// Open 用与生产相同的装配 (storage.OpenMySQL) 连接本进程测试共用的临时库 (见包说明), 测试结束时关闭连接。
func Open(t testing.TB) *gorm.DB {
	t.Helper()
	return open(t, sharedDSN(t))
}

func sharedDSN(t testing.TB) string {
	t.Helper()
	dsn := requireDSN(t)
	if !shared.owned {
		t.Fatal("本包的 TestMain 没有调 storagetest.Main: 共用的临时库没人删")
	}
	scratch, err := shared.open(context.WithoutCancel(t.Context()), dsn)
	if err != nil {
		t.Fatalf("新建测试共用的临时库失败 (%s 的账号需要建库权限): %v", DSNEnv, err)
	}
	return scratch
}

// OpenCountingMatchedRows 同 Open, 但这条连接上 UPDATE 的 RowsAffected 是
// 【匹配到的行数】而不是默认的【实际改变的行数】(驱动的 clientFoundRows)。
//
// 用途: 验证依赖 RowsAffected 做判断的代码不依赖这个连接参数。例如
// "UPDATE … SET consumed = 1 WHERE … AND consumed = 0" 在默认语义下, 去掉
// consumed = 0 也照样得到 0 行 (把 1 写成 1 不算改变), 只有在这种语义下
// 那个条件才决定对错。连接串在哪个部署里带不带这个参数, 代码都得对。
func OpenCountingMatchedRows(t testing.TB) *gorm.DB {
	t.Helper()
	dsn, err := modifyDSN(sharedDSN(t), func(d *gormmysql.Dialector) { d.DSNConfig.ClientFoundRows = true })
	if err != nil {
		t.Fatal(err)
	}
	return open(t, dsn)
}

// OpenScratchDatabase 新建一个本次测试独占的空库并连上它, 测试结束时删掉整个库。
//
// 给需要建表、改表的测试用 (表结构迁移): 这类测试不能在共用的库上跑。
// 用的是 AKASHA_TEST_DB_DSN 里的账号, 它要有建库与删库的权限。
func OpenScratchDatabase(t testing.TB) *gorm.DB {
	t.Helper()
	admin, name, dsn, err := createDatabase(t.Context(), requireDSN(t))
	if err != nil {
		t.Fatalf("新建临时库失败 (%s 的账号需要建库权限): %v", DSNEnv, err)
	}
	t.Cleanup(func() {
		if err := dropDatabase(admin, name); err != nil {
			t.Errorf("删除临时库 %s 失败: %v", name, err)
		}
	})
	return open(t, dsn)
}

// scratchSeq 同一进程里建的几个临时库名互不相同。
var scratchSeq atomic.Int64

// createDatabase 新建一个临时库, 交回不带库名的连接串、库名与连到它的连接串。
func createDatabase(ctx context.Context, dsn string) (admin, name, scratch string, err error) {
	// 库名由测试自己生成 (只含字母、数字、下划线), 不来自任何输入
	name = fmt.Sprintf("akasha_scratch_%d_%d", time.Now().UnixNano(), scratchSeq.Add(1))
	if admin, err = modifyDSN(dsn, func(d *gormmysql.Dialector) { d.DSNConfig.DBName = "" }); err != nil {
		return "", "", "", err
	}
	if scratch, err = modifyDSN(dsn, func(d *gormmysql.Dialector) { d.DSNConfig.DBName = name }); err != nil {
		return "", "", "", err
	}
	err = withConnection(admin, func(db *gorm.DB) error {
		return db.WithContext(ctx).Exec("CREATE DATABASE `" + name + "` COLLATE utf8mb4_bin").Error
	})
	if err != nil {
		return "", "", "", err
	}
	return admin, name, scratch, nil
}

func dropDatabase(admin, name string) error {
	return withConnection(admin, func(db *gorm.DB) error { return db.Exec("DROP DATABASE IF EXISTS `" + name + "`").Error })
}

// modifyDSN 用驱动自己的解析与格式化改连接串 (d.DSNConfig 是每次新解析出来的一份), 不拼接。
func modifyDSN(dsn string, change func(d *gormmysql.Dialector)) (string, error) {
	d, ok := gormmysql.Open(dsn).(*gormmysql.Dialector)
	if !ok || d.DSNConfig == nil {
		return "", fmt.Errorf("%s 无法解析为 MySQL 连接串", DSNEnv)
	}
	change(d)
	return d.DSNConfig.FormatDSN(), nil
}

// OpenMigratedScratchDatabase 同 OpenScratchDatabase, 并把表结构迁移到最新。
//
// 给要"整张表"做断言或操作的测试用: 例如按时间清理 (共用库里清理会删掉别人的行)、
// 要求表里只有自己写入的行。连同建库与迁移约几秒。
func OpenMigratedScratchDatabase(t testing.TB) *gorm.DB {
	t.Helper()
	db := OpenScratchDatabase(t)
	if _, err := storage.MigrateUp(t.Context(), db); err != nil {
		t.Fatalf("临时库迁移失败: %v", err)
	}
	return db
}

func requireDSN(t testing.TB) string {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: 跳过需要数据库的测试")
	}
	dsn, ok := os.LookupEnv(DSNEnv)
	if !ok || dsn == "" {
		t.Fatalf("未设置 %s。需要数据库的测试不能静默跳过: 设置它, 或用 go test -short 只跑不需要数据库的测试", DSNEnv)
	}
	return dsn
}

func open(t testing.TB, dsn string) *gorm.DB {
	t.Helper()
	db, err := connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("连接测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		if err := closeDatabase(db); err != nil {
			t.Logf("关闭测试数据库连接失败: %v", err)
		}
	})
	return db
}

func connect(ctx context.Context, dsn string) (*gorm.DB, error) {
	level, err := storage.ParseLogLevel("silent")
	if err != nil {
		return nil, err
	}
	db, err := storage.OpenMySQL(dsn, level)
	if err != nil {
		return nil, err
	}
	if err := storage.PingContext(ctx, db); err != nil {
		return nil, errors.Join(err, closeDatabase(db))
	}
	return db, nil
}

// withConnection 临时连上去做一件事, 做完就关。
func withConnection(dsn string, do func(*gorm.DB) error) error {
	db, err := connect(context.Background(), dsn)
	if err != nil {
		return err
	}
	return errors.Join(do(db), closeDatabase(db))
}

func closeDatabase(db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}
