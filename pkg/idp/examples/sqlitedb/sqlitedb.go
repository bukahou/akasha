// Package sqlitedb 示例里打开 SQLite 的唯一一处: 注册驱动 (modernc.org/sqlite), 按 sqlstore 的要求
// 设置连接; 另有按顺序执行迁移的小工具, 与按结果码认出「撞唯一约束」(驱动相关的知识只在这里)。
package sqlitedb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"

	"modernc.org/sqlite" // 同时注册驱动 "sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// IsUniqueViolation err 是 SQLite 的「撞唯一约束」(按扩展结果码判断, 不看错误文字)。
func IsUniqueViolation(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE
}

// BusyTimeoutMillis 写锁被占时排队等多久 (毫秒)。sqlstore 要求设: 不设时并发的写立即得到
// "database is locked"。
const BusyTimeoutMillis = 10000

// Open 打开 (不存在就新建) path 处的 SQLite 文件。每个连接都设 busy_timeout、WAL、外键。
func Open(ctx context.Context, path string) (*sql.DB, error) {
	if path == "" {
		return nil, errors.New("sqlitedb: 数据库文件路径为空")
	}
	q := url.Values{"_pragma": {
		fmt.Sprintf("busy_timeout(%d)", BusyTimeoutMillis),
		"journal_mode(WAL)",
		"foreign_keys(1)",
	}}
	dsn := (&url.URL{Scheme: "file", Opaque: path, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlitedb: 打开 %s: %w", path, err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close() // 连不上时关掉连接池; 返回的是连不上的那个错误
		return nil, fmt.Errorf("sqlitedb: 打开 %s: %w", path, err)
	}
	return db, nil
}

// Migrate 按顺序执行 steps 里还没执行过的那些 (已执行到第几步记在 PRAGMA user_version)。
// 每一步在一个事务里执行并推进版本号: 一步失败, 这一步什么都不留, 版本号不动。
// 库里的版本号比 steps 还多时返回错误 (程序比库旧)。
func Migrate(ctx context.Context, db *sql.DB, steps []string) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("sqlitedb: 读版本号: %w", err)
	}
	if version > len(steps) {
		return fmt.Errorf("sqlitedb: 库的版本 %d 比程序认识的 %d 新", version, len(steps))
	}
	for i := version; i < len(steps); i++ {
		if err := migrateStep(ctx, db, steps[i], i+1); err != nil {
			return fmt.Errorf("sqlitedb: 第 %d 步迁移: %w", i+1, err)
		}
	}
	return nil
}

func migrateStep(ctx context.Context, db *sql.DB, step string, version int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	if _, err := tx.ExecContext(ctx, step); err != nil {
		return err
	}
	// PRAGMA 不收占位符; version 是本函数算出的整数
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
		return err
	}
	return tx.Commit()
}
