package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

// Component 一组表在版本表里的组名。
type Component string

const (
	// ComponentRecords 协议状态的表 (Records)
	ComponentRecords Component = "records"
	// ComponentAccounts 账号的表 (Accounts; 自己实现 account.Store 的应用不需要)
	ComponentAccounts Component = "accounts"
	// ComponentMCPAccess MCP 入口的表 (MCPRecords)
	ComponentMCPAccess Component = "mcpaccess"
)

// 建表步骤。⛔ 已发布的步骤逐字节不变 (steps_test.go 冻结了每一步的 Checksum): 改表结构只追加新的一步。
// SQLite 的第 1 步就是原来的完整建表语句 (RecordsSchema / AccountsSchema, 字节不变) 外加版本表与登记;
// 已经按原来的语句建好表的库执行 AdoptExistingSchema 给的语句补登第 1 步, 之后照常从第 2 步迁移。

var (
	sqliteRecordsSteps = []sqlschema.Step{{
		Component: string(ComponentRecords), Version: 1, Name: "授权码、refresh、pairwise 映射、同意记录",
		Statements: []string{sqlschema.CreateVersionTable(sqlschema.FlavorSQLite), sqliteRecordsSchema,
			sqlschema.RecordVersion(string(ComponentRecords), 1)},
	}, {
		Component: string(ComponentRecords), Version: 2, Name: recordsStep2Name,
		Statements: append(slices.Clone(sqliteRecordsStep2), sqlschema.RecordVersion(string(ComponentRecords), 2)),
	}}
	sqliteAccountsSteps = []sqlschema.Step{{
		Component: string(ComponentAccounts), Version: 1, Name: "用户与上游身份关联",
		Statements: []string{sqlschema.CreateVersionTable(sqlschema.FlavorSQLite), sqliteAccountsSchema,
			sqlschema.RecordVersion(string(ComponentAccounts), 1)},
	}}
	mysqlRecordsSteps = []sqlschema.Step{{
		Component: string(ComponentRecords), Version: 1, Name: "授权码、refresh、pairwise 映射、同意记录",
		Statements: slices.Concat([]string{sqlschema.CreateVersionTable(sqlschema.FlavorMySQL)}, mysqlRecordsTables,
			[]string{sqlschema.RecordVersion(string(ComponentRecords), 1)}),
	}, {
		Component: string(ComponentRecords), Version: 2, Name: recordsStep2Name,
		Statements: append(slices.Clone(mysqlRecordsStep2), sqlschema.RecordVersion(string(ComponentRecords), 2)),
	}}
	mysqlAccountsSteps = []sqlschema.Step{{
		Component: string(ComponentAccounts), Version: 1, Name: "用户与上游身份关联",
		Statements: slices.Concat([]string{sqlschema.CreateVersionTable(sqlschema.FlavorMySQL)}, mysqlAccountsTables,
			[]string{sqlschema.RecordVersion(string(ComponentAccounts), 1)}),
	}}
)

// recordsStep2Name Records 第 2 步: 稳定键的墓碑 (现在没有代码读写它), 以及第 1 步发布之后才要的列与索引。
const recordsStep2Name = "稳定键的墓碑; 续期换掉的时刻; 清理与按用户清除用的索引"

// sqliteRecordsStep2 SQLite 的第 1 步早已发布, 后来要的列与索引只能在这里补。先建表、后动已有的表。
var sqliteRecordsStep2 = []string{
	`CREATE TABLE idp_stable_key_tombstones (
  key_digest TEXT    PRIMARY KEY CHECK (length(key_digest) = 64), -- account.StableKeyDigest (不存稳定键本身); 只增不删
  buried_at  INTEGER NOT NULL
)`,
	// 续期把它换掉的时刻 (重用宽限从它算起); NULL = 不是续期换掉的
	`ALTER TABLE idp_refresh_tokens ADD COLUMN replaced_at INTEGER`,
	`CREATE INDEX idp_refresh_tokens_purge ON idp_refresh_tokens (family_started_at, expires_at)`,
	// 清理改按链的起点, 只按过期时刻的那个索引没有用处了
	`DROP INDEX idp_refresh_tokens_expires`,
	`CREATE INDEX idp_pairwise_subs_user ON idp_pairwise_subs (user_id)`,
}

// mysqlRecordsStep2 只有一张新表: 那些列与索引在第 1 步的建表语句里。MySQL / TiDB 的 DDL 不在事务里, 一步里不动已有的表,
// 做到一半断掉就只需要删掉这张还空着的新表再来 (见 sqlschema 的包说明)。
var mysqlRecordsStep2 = []string{
	`CREATE TABLE idp_stable_key_tombstones (
  key_digest VARBINARY(64) NOT NULL PRIMARY KEY,
  buried_at  BIGINT        NOT NULL
)` + mysqlTableOptions,
}

// Migrations 一组表的编号建表步骤, 按顺序交给应用的迁移工具执行 (库不建表)。不认识的组返回 nil。
func (d Dialect) Migrations(c Component) []sqlschema.Step {
	var steps []sqlschema.Step
	switch c {
	case ComponentRecords:
		steps = d.recordsSteps
	case ComponentAccounts:
		steps = d.accountsSteps
	case ComponentMCPAccess:
		steps = d.mcpSteps
	}
	out := slices.Clone(steps)
	for i := range out {
		out[i].Statements = slices.Clone(out[i].Statements)
	}
	return out
}

// AdoptExistingSchema 补登版本的语句: 已经按 RecordsSchema / AccountsSchema 建好表 (还没有版本表) 的库执行它们,
// 把这一组记为第 1 步, 之后从第 2 步起照常迁移。只执行一次 (再执行一次撞版本表的主键)。
//
// 先只读地核对第 1 步的表都在 (缺哪张就报错, 不交出语句): 没建过表的库补登了版本, CheckSchema 照样通过, 到第一次用才报错。
func (d Dialect) AdoptExistingSchema(ctx context.Context, db *sql.DB, c Component) ([]string, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	steps := d.Migrations(c)
	if len(steps) == 0 {
		return nil, fmt.Errorf("sqlstore: 不认识的组 %q", c)
	}
	if db == nil {
		return nil, errNoDB
	}
	for _, table := range steps[0].CreatedTables() {
		// 只看读不读得了; 表名来自本包写死的建表语句
		rows, err := db.QueryContext(ctx, "SELECT 1 FROM "+table+" WHERE 1 = 0")
		if err == nil {
			err = errors.Join(rows.Err(), rows.Close())
		}
		if err != nil {
			return nil, fmt.Errorf("sqlstore: 读不了表 %s, 不能补登 %s 的第 1 步 (没建过表的库从第 1 步起执行): %w", table, c, err)
		}
	}
	return []string{sqlschema.CreateVersionTable(d.flavor), sqlschema.RecordVersion(string(c), 1)}, nil
}

// CheckSchema 核对库里这几组表的结构版本够不够 (应用启动时调, 给出它用到的组; 不够或读不了版本表就拒绝启动)。
func CheckSchema(ctx context.Context, db *sql.DB, d Dialect, components ...Component) error {
	if err := d.check(); err != nil {
		return err
	}
	if len(components) == 0 {
		return errors.New("sqlstore: CheckSchema 至少要给一组表")
	}
	want := map[string]int{}
	for _, c := range components {
		steps := d.Migrations(c)
		if len(steps) == 0 {
			return fmt.Errorf("sqlstore: 不认识的组 %q", c)
		}
		want[string(c)] = len(steps)
	}
	return sqlschema.Check(ctx, db, want)
}
