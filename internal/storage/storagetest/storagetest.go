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
// 测试写入的行必须带本次运行独有的标记, 并在 t.Cleanup 里删掉 ——
// 库可能是多人共用的开发库。
package storagetest

import (
	"fmt"
	"os"
	"testing"
	"time"

	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
)

// DSNEnv 测试数据库连接串所在的环境变量。
const DSNEnv = "AKASHA_TEST_DB_DSN"

// Open 用与生产相同的装配 (storage.OpenMySQL) 连接测试数据库, 测试结束时关闭。
func Open(t testing.TB) *gorm.DB {
	t.Helper()
	return open(t, requireDSN(t))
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
	dsn := requireDSN(t)
	// 用驱动自己的解析与格式化改参数, 不拼接连接串
	dialector, ok := gormmysql.Open(dsn).(*gormmysql.Dialector)
	if !ok || dialector.DSNConfig == nil {
		t.Fatalf("%s 无法解析为 MySQL 连接串", DSNEnv)
	}
	cfg := dialector.DSNConfig.Clone()
	cfg.ClientFoundRows = true
	return open(t, cfg.FormatDSN())
}

// OpenScratchDatabase 新建一个本次测试独占的空库并连上它, 测试结束时删掉整个库。
//
// 给需要建表、改表的测试用 (表结构迁移): 这类测试不能在共用的库上跑。
// 用的是 AKASHA_TEST_DB_DSN 里的账号, 它要有建库与删库的权限。
func OpenScratchDatabase(t testing.TB) *gorm.DB {
	t.Helper()
	dsn := requireDSN(t)
	dialector, ok := gormmysql.Open(dsn).(*gormmysql.Dialector)
	if !ok || dialector.DSNConfig == nil {
		t.Fatalf("%s 无法解析为 MySQL 连接串", DSNEnv)
	}
	// 库名由测试自己生成 (只含字母、数字、下划线), 不来自任何输入
	name := fmt.Sprintf("akasha_scratch_%d", time.Now().UnixNano())

	server := dialector.DSNConfig.Clone()
	server.DBName = ""
	admin := open(t, server.FormatDSN())
	if err := admin.Exec("CREATE DATABASE `" + name + "`").Error; err != nil {
		t.Fatalf("新建临时库失败 (%s 的账号需要建库权限): %v", DSNEnv, err)
	}
	t.Cleanup(func() {
		if err := admin.Exec("DROP DATABASE IF EXISTS `" + name + "`").Error; err != nil {
			t.Errorf("删除临时库 %s 失败: %v", name, err)
		}
	})

	scratch := dialector.DSNConfig.Clone()
	scratch.DBName = name
	return open(t, scratch.FormatDSN())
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
	level, err := storage.ParseLogLevel("silent")
	if err != nil {
		t.Fatalf("解析日志级别失败: %v", err)
	}
	db, err := storage.OpenMySQL(dsn, level)
	if err != nil {
		t.Fatalf("连接测试数据库失败: %v", err)
	}
	if err := storage.PingContext(t.Context(), db); err != nil {
		t.Fatalf("测试数据库不可达: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, err := db.DB()
		if err == nil {
			err = sqlDB.Close()
		}
		if err != nil {
			t.Logf("关闭测试数据库连接失败: %v", err)
		}
	})
	return db
}
