package sqlstore

import (
	_ "embed"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

// Dialect 一种数据库的写法: 占位符怎么写、建表语句与编号的建表步骤、几处写法不同的语句。
//
// 语句尽量只用 SQLite 与 PostgreSQL 都认的写法 (ON CONFLICT DO NOTHING、RETURNING、整数存时刻)。MySQL / TiDB
// 不认 RETURNING 与 ON CONFLICT, 那几处按方言分开 (插入取编号用 LastInsertId; 撤销同意用事务)。
// 零值不可用 (NewRecords / NewAccounts 返回错误)。
type Dialect struct {
	name string
	// bind 把语句里的 ? 改成这种数据库的占位符 (SQLite、MySQL 原样)
	bind           func(query string) string
	recordsSchema  string
	accountsSchema string
	flavor         sqlschema.Flavor
	// returning 认 INSERT / UPDATE … RETURNING (SQLite); 否则插入后取 LastInsertId、要交回行号的更新放进事务
	returning bool
	// recordPairwise 登记 pairwise 映射: 已有时什么都不做, 不报错
	recordPairwise string
	// buryStableKey 记下注销的稳定键 (摘要): 已有时什么都不做, 不报错
	buryStableKey string
	recordsSteps  []sqlschema.Step
	accountsSteps []sqlschema.Step
	mcpSteps      []sqlschema.Step
}

// SQLite SQLite 3.35 起。连接的设置见包说明 (busy_timeout 必须设)。
var SQLite = Dialect{
	name:           "sqlite",
	bind:           func(q string) string { return q },
	recordsSchema:  sqliteRecordsSchema,
	accountsSchema: sqliteAccountsSchema,
	flavor:         sqlschema.FlavorSQLite,
	returning:      true,
	recordPairwise: `INSERT INTO idp_pairwise_subs (client_id, sub, user_id, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT DO NOTHING`,
	buryStableKey: `INSERT INTO idp_stable_key_tombstones (key_digest, buried_at) VALUES (?, ?) ON CONFLICT DO NOTHING`,
	recordsSteps:  sqliteRecordsSteps,
	accountsSteps: sqliteAccountsSteps,
	mcpSteps:      sqliteMCPSteps,
}

// MySQL MySQL 8.0 与 TiDB。连接要求见包说明 (严格模式、TiDB 用悲观事务)。
var MySQL = Dialect{
	name:           "mysql",
	bind:           func(q string) string { return q },
	recordsSchema:  sqlschema.Step{Statements: mysqlRecordsTables}.Script(),
	accountsSchema: sqlschema.Step{Statements: mysqlAccountsTables}.Script(),
	flavor:         sqlschema.FlavorMySQL,
	// INSERT IGNORE 会把列宽超长等错误也降成警告 (值被截断后照样写进去); 这里只吞主键冲突
	recordPairwise: `INSERT INTO idp_pairwise_subs (client_id, sub, user_id, created_at) VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE client_id = client_id`,
	buryStableKey: `INSERT INTO idp_stable_key_tombstones (key_digest, buried_at) VALUES (?, ?)
		ON DUPLICATE KEY UPDATE key_digest = key_digest`,
	recordsSteps:  mysqlRecordsSteps,
	accountsSteps: mysqlAccountsSteps,
	mcpSteps:      mysqlMCPSteps,
}

//go:embed schema/sqlite_records.sql
var sqliteRecordsSchema string

//go:embed schema/sqlite_accounts.sql
var sqliteAccountsSchema string

// Name 方言的名字 ("sqlite"、"mysql")。
func (d Dialect) Name() string { return d.name }

// RecordsSchema 建表步骤第 1 步的建表语句 (授权码、refresh、pairwise 映射、同意记录), 一段脚本。SQLite 的这一段早已发布、
// 不再变, Records 还要第 2 步补的列: 用它建的表再执行 AdoptExistingSchema 给的语句与 Migrations 的第 2 步起。
// 由应用放进自己的迁移执行; 库不建表。新的应用改用 Migrations (编号的步骤, 带版本登记; MySQL / TiDB 的一段脚本
// 要连接开了多语句才能一次执行, 步骤则每项一条)。
func (d Dialect) RecordsSchema() string { return d.recordsSchema }

// AccountsSchema Accounts 要的建表语句 (用户、上游身份关联)。自己实现 account.Store 的应用不需要它。
func (d Dialect) AccountsSchema() string { return d.accountsSchema }

// errNoDialect 没给方言 (零值)。
var errNoDialect = errors.New("sqlstore: 没有指定方言 (用 sqlstore.SQLite 或 sqlstore.MySQL)")

// errNoDB 没给数据库连接。
var errNoDB = errors.New("sqlstore: 数据库连接为 nil")

func (d Dialect) check() error {
	if d.bind == nil {
		return errNoDialect
	}
	return nil
}
