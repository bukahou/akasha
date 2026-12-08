package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/bukahou/akasha/internal/config"
	"github.com/bukahou/akasha/internal/storage"
)

// migrateTimeout 一次迁移子命令的总时限。TiDB 的加列只改元数据, 秒级完成;
// 时限只为不让一次卡住的连接无限挂着。
const migrateTimeout = 5 * time.Minute

const migrateUsage = `用法: akasha migrate <status|up>
  status  列出每个迁移是否已在当前库上执行 (只读)
  up      依次执行全部未执行的迁移
只读取 AKASHA_DB_DSN (与可选的 AKASHA_DB_LOG_LEVEL), 不要求其余配置。`

// runMigrate akasha migrate <status|up>。返回进程退出码。
//
// 迁移由人执行, 服务启动时只核对版本 (storage.CheckSchemaVersion): 生产库的结构
// 变更要先经过批准, 不能随着一次部署自动发生。
func runMigrate(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "status" && args[0] != "up") {
		fmt.Fprintln(stderr, migrateUsage)
		return 2
	}
	dbCfg, err := config.LoadDatabaseConfig()
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	level, err := storage.ParseLogLevel(dbCfg.DBLogLevel)
	if err != nil {
		fmt.Fprintf(stderr, "✗ AKASHA_DB_LOG_LEVEL: %v\n", err)
		return 1
	}
	db, err := storage.OpenMySQL(dbCfg.DBDSN, level)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	defer func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), migrateTimeout)
	defer cancel()

	if args[0] == "up" {
		applied, err := storage.MigrateUp(ctx, db)
		for _, m := range applied {
			fmt.Fprintf(stdout, "已执行 %s\n", m.Name)
		}
		if err != nil {
			fmt.Fprintf(stderr, "✗ 迁移失败: %v\n", err)
			return 1
		}
		if len(applied) == 0 {
			fmt.Fprintln(stdout, "没有待执行的迁移")
		}
	}

	statuses, err := storage.MigrationStatuses(ctx, db)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	for _, m := range statuses {
		state := "待执行"
		if m.Applied {
			state = "已执行"
		}
		fmt.Fprintf(stdout, "%s  %s\n", state, m.Name)
	}
	current, err := storage.SchemaVersion(ctx, db)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "当前版本 %d, 程序需要 %d\n", current, statuses[len(statuses)-1].Version)
	return 0
}
