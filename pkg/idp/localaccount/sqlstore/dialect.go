package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

// Dialect 一种数据库的写法: 建表步骤与几处写法不同的语句 (插入或更新、写之后读回)。零值不可用。
type Dialect struct {
	name  string
	steps []sqlschema.Step
	// returning 写的语句能带 RETURNING (SQLite): 写与读回是一条语句; 否则 (MySQL) 写与读回放在一个事务里
	returning bool
	// repeatUpsertArgs 插入或更新的「更新」部分要把值再传一遍 (MySQL 的 ON DUPLICATE KEY UPDATE; SQLite 用 excluded)
	repeatUpsertArgs bool
	// limitedDelete DELETE 能直接带 ORDER BY … LIMIT (MySQL; SQLite 默认没编进去)
	limitedDelete bool
	q             queries
}

// queries 两种方言写法不同的语句。
type queries struct {
	putFlow, bumpCounter, bumpDecaying, issueCode, advanceEpoch string
}

// SQLite SQLite 3.35 起 (用到 RETURNING 与 ON CONFLICT DO UPDATE)。连接的设置同 store/sqlstore 的包说明
// (busy_timeout 必须设)。
var SQLite = Dialect{
	name: "sqlite", steps: sqliteSteps, returning: true,
	q: queries{
		putFlow: `INSERT INTO idp_local_flows (flow_key, value, nonce, expires_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (flow_key) DO UPDATE SET value = excluded.value, nonce = excluded.nonce, expires_at = excluded.expires_at`,
		bumpCounter: `INSERT INTO idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from) VALUES (?, ?, 1, ?, ?)
			ON CONFLICT (dimension, counter_key) DO UPDATE SET fail_count = fail_count + 1, decay_from = excluded.decay_from`,
		// 参数的次序与 MySQL 的那一条相同 (见 decayingArgs)。SQLite 的整数除法舍去小数; SET 里各列看到的都是旧值
		bumpDecaying: `INSERT INTO idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from) VALUES (?, ?, 1, ?, ?)
			ON CONFLICT (dimension, counter_key) DO UPDATE SET
			fail_count = min(?, max(0, min(?, fail_count) - max(0, (? - decay_from) / ?)) + 1),
			decay_from = decay_from + max(0, (? - decay_from) / ?) * ?`,
		issueCode: `INSERT INTO idp_local_codes (purpose, subject, id, code_hash, payload, attempts, expires_at, consumed_at)
			VALUES (?, ?, ?, ?, ?, 0, ?, NULL)
			ON CONFLICT (purpose, subject) DO UPDATE SET id = excluded.id, code_hash = excluded.code_hash, payload = excluded.payload,
			attempts = 0, expires_at = excluded.expires_at, consumed_at = NULL`,
		advanceEpoch: `INSERT INTO idp_local_epochs (epoch_key, epoch) VALUES (?, ?)
			ON CONFLICT (epoch_key) DO UPDATE SET epoch = excluded.epoch WHERE excluded.epoch > idp_local_epochs.epoch`,
	},
}

// MySQL MySQL 8.0 与 TiDB。连接要求:
//   - sql_mode 含 STRICT_TRANS_TABLES (两者的默认): 否则超长的值被截断而不是报错;
//   - TiDB 用悲观事务 (默认): 乐观事务下并发的自增在提交时冲突, 计数返回错误;
//   - 不要求 multiStatements: 每项建表语句单独执行。
//
// UPDATE 的受影响行数按默认的「实际改变的行数」或 clientFoundRows 的「匹配到的行数」都对: 每条带条件的 UPDATE 在
// 匹配到时总会改变至少一列; 可能一列都没变的那条插入或更新 (次数已到封顶、又没满一个衰减间隔) 不看受影响行数 (upsertThenRead)。
var MySQL = Dialect{
	name: "mysql", steps: mysqlSteps, repeatUpsertArgs: true, limitedDelete: true,
	q: queries{
		// ON DUPLICATE KEY UPDATE 里不用 VALUES() (MySQL 8.0.20 起弃用、TiDB 照旧支持): 参数传两遍
		putFlow: `INSERT INTO idp_local_flows (flow_key, value, nonce, expires_at) VALUES (?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE value = ?, nonce = ?, expires_at = ?`,
		bumpCounter: `INSERT INTO idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from) VALUES (?, ?, 1, ?, ?)
			ON DUPLICATE KEY UPDATE fail_count = fail_count + 1, decay_from = ?`,
		// ⚠️ 先写 fail_count、后写 decay_from, 不能换: MySQL 与 TiDB 从左到右赋值, 后面的表达式看到的是前面已经改过的值。
		// 换过来的话, 算次数时起点已经前移过, 间隔数总是 0, 次数只增不减。decay_from 的右边只用它自己, 不受前面影响
		bumpDecaying: `INSERT INTO idp_local_counters (dimension, counter_key, fail_count, first_fail_at, decay_from) VALUES (?, ?, 1, ?, ?)
			ON DUPLICATE KEY UPDATE
			fail_count = LEAST(?, GREATEST(0, LEAST(?, fail_count) - GREATEST(0, (? - decay_from) DIV ?)) + 1),
			decay_from = decay_from + GREATEST(0, (? - decay_from) DIV ?) * ?`,
		issueCode: `INSERT INTO idp_local_codes (purpose, subject, id, code_hash, payload, attempts, expires_at, consumed_at)
			VALUES (?, ?, ?, ?, ?, 0, ?, NULL)
			ON DUPLICATE KEY UPDATE id = ?, code_hash = ?, payload = ?, attempts = 0, expires_at = ?, consumed_at = NULL`,
		advanceEpoch: `INSERT INTO idp_local_epochs (epoch_key, epoch) VALUES (?, ?) ON DUPLICATE KEY UPDATE epoch = GREATEST(epoch, ?)`,
	},
}

// Name 方言的名字 ("sqlite"、"mysql")。
func (d Dialect) Name() string { return d.name }

// Migrations 编号的建表步骤 (组 Component), 按顺序交给应用的迁移工具执行。库不建表。
func (d Dialect) Migrations() []sqlschema.Step {
	out := slices.Clone(d.steps)
	for i := range out {
		out[i].Statements = slices.Clone(out[i].Statements)
	}
	return out
}

// CheckSchema 核对库里本包的表结构版本够不够 (应用启动时调; 不够或读不了版本表就拒绝启动)。
func CheckSchema(ctx context.Context, db *sql.DB, d Dialect) error {
	if err := d.check(); err != nil {
		return err
	}
	return sqlschema.Check(ctx, db, map[string]int{Component: len(d.steps)})
}

var (
	errNoDialect = errors.New("localaccount/sqlstore: 没有指定方言 (用 sqlstore.SQLite 或 sqlstore.MySQL)")
	errNoDB      = errors.New("localaccount/sqlstore: 数据库连接为 nil")
)

func (d Dialect) check() error {
	if d.name == "" {
		return errNoDialect
	}
	return nil
}

// deleteOldest 删掉 table 里 column 早于参数一的、最早的那几行 (最多参数二行)。
func (d Dialect) deleteOldest(table, column string) string {
	oldest := " WHERE " + column + " < ? ORDER BY " + column + " LIMIT ?"
	if d.limitedDelete {
		return "DELETE FROM " + table + oldest
	}
	return "DELETE FROM " + table + " WHERE rowid IN (SELECT rowid FROM " + table + oldest + ")"
}

// upsertArgs MySQL 的 ON DUPLICATE KEY UPDATE 要把更新的值再传一遍; SQLite 用 excluded, 不用。
func (d Dialect) upsertArgs(insert []any, update ...any) []any {
	if !d.repeatUpsertArgs {
		return insert
	}
	return append(insert, update...)
}
