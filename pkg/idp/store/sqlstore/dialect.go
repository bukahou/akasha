package sqlstore

import (
	_ "embed"
	"errors"
)

// Dialect 一种数据库的写法: 占位符怎么写、建表语句是哪一份。
//
// 语句本身只用 SQLite 与 PostgreSQL 都认的写法 (ON CONFLICT DO NOTHING、RETURNING、整数存时刻),
// 换一种这样的数据库只要加一个 Dialect (占位符改写与一份建表语句), 不改语句。现在只有 SQLite。
// 零值不可用 (NewRecords / NewAccounts 返回错误)。
type Dialect struct {
	name string
	// bind 把语句里的 ? 改成这种数据库的占位符 (SQLite 原样)
	bind           func(query string) string
	recordsSchema  string
	accountsSchema string
}

// SQLite SQLite 3.35 起。连接的设置见包说明 (busy_timeout 必须设)。
var SQLite = Dialect{
	name:           "sqlite",
	bind:           func(q string) string { return q },
	recordsSchema:  sqliteRecordsSchema,
	accountsSchema: sqliteAccountsSchema,
}

//go:embed schema/sqlite_records.sql
var sqliteRecordsSchema string

//go:embed schema/sqlite_accounts.sql
var sqliteAccountsSchema string

// Name 方言的名字 (如 "sqlite")。
func (d Dialect) Name() string { return d.name }

// RecordsSchema Records 要的建表语句 (授权码、refresh、pairwise 映射、同意记录)。
// 由应用放进自己的迁移执行; 库不建表。
func (d Dialect) RecordsSchema() string { return d.recordsSchema }

// AccountsSchema Accounts 要的建表语句 (用户、上游身份关联)。自己实现 account.Store 的应用不需要它。
func (d Dialect) AccountsSchema() string { return d.accountsSchema }

// errNoDialect 没给方言 (零值)。
var errNoDialect = errors.New("sqlstore: 没有指定方言 (用 sqlstore.SQLite)")

// errNoDB 没给数据库连接。
var errNoDB = errors.New("sqlstore: 数据库连接为 nil")

func (d Dialect) check() error {
	if d.bind == nil {
		return errNoDialect
	}
	return nil
}
