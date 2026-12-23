package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/bukahou/akasha/pkg/idp/internal/deadlock"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// 写的几种做法。被数据库选成死锁的牺牲者 (MySQL / TiDB 的 1213) 时, 整条语句或整个事务重来一次; 再失败就把错误交回去。

// conn 应用的连接与它的方言。
type conn struct {
	db *sql.DB
	d  Dialect
}

func newConn(db *sql.DB, d Dialect) (conn, error) {
	if db == nil {
		return conn{}, errNoDB
	}
	if err := d.check(); err != nil {
		return conn{}, err
	}
	return conn{db: db, d: d}, nil
}

// exec 一条自动提交的写, 返回受影响行数。
func (c conn) exec(ctx context.Context, query string, args ...any) (int64, error) {
	var n int64
	err := deadlock.RetryOnce(func() (err error) {
		n, err = c.execIn(ctx, c.db, query, args...)
		return err
	})
	return n, err
}

func (c conn) execIn(ctx context.Context, q execQuerier, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, c.d.bind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// inTx 一个事务, 隔离级别是读已提交: 一致性靠写拿到的行锁, 不靠快照; 可重复读的间隙锁会让动不同用户的两个事务也互相死锁。
// SQLite 没有这一层 (写本来就是串行的), 用默认的。f 可能跑两次 (死锁之后重来), 它写的变量要在开头重置或只在成功时赋值。
func (c conn) inTx(ctx context.Context, f func(tx *sql.Tx) error) error {
	return deadlock.RetryOnce(func() error {
		tx, err := c.db.BeginTx(ctx, c.d.txOptions())
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
		if err := f(tx); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// txOptions 见 inTx。
func (d Dialect) txOptions() *sql.TxOptions {
	if d.returning {
		return nil
	}
	return &sql.TxOptions{Isolation: sql.LevelReadCommitted}
}

// settling 兑换与续期各自动哪张表: 标掉旧的那一行的 UPDATE = "UPDATE table SET set WHERE 是这一行 AND fresh"。
type settling struct {
	table, hashColumn string
	set, fresh        string
}

func (t grantTables) settleCode() settling {
	return settling{t.codes, "code_hash", "consumed = 1", "consumed = 0 AND expires_at > ?"}
}

// settleRefresh 换掉的时刻存成整秒, 往早里截。
func (t grantTables) settleRefresh() settling {
	return settling{t.refreshes, "token_hash", "revoked = 1, replaced_at = ?", "revoked = 0 AND expires_at > ?"}
}

// settle 兑换与续期的落定: 一条带条件的 UPDATE 把哈希是 hash 的那一行标掉, 标上了再登记 next 与和它一起签出的 access (nil = 没有要登记的),
// 在一个事务里。
// 没标上返回 false; 登记失败时连同标记一起回滚, 旧的仍可用。
//
// 条件与标记在同一条语句里, 并发时只有一个命中这一行; 另一个等在行锁上, 等到时 next 已经提交。
//
// MySQL / TiDB 上先按哈希找出行号 (一行的行号不变, 不必在事务里), 再按行号更新: 按哈希更新时 TiDB 先锁唯一索引、后锁行,
// 而撤销 (按用户、按组更新) 先锁行、后锁唯一索引, 两条语句单独就会互相死锁。SQLite 的写是串行的, 行号又会重用, 直接按哈希更新。
func (r *grants) settle(ctx context.Context, s settling, hash string, next *op.RefreshToken, access *op.AccessToken, setArgs []any, now int64) (bool, error) {
	row, key := s.hashColumn+" = ?", any(hash)
	if !r.d.returning {
		var id int64
		err := r.db.QueryRowContext(ctx, r.d.bind("SELECT id FROM "+s.table+" WHERE "+s.hashColumn+" = ?"), hash).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		row, key = "id = ?", id
	}
	var (
		won    bool
		nextID int64
	)
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		n, err := r.execIn(ctx, tx, "UPDATE "+s.table+" SET "+s.set+" WHERE "+row+" AND "+s.fresh, append(slices.Clone(setArgs), key, now)...)
		won = n > 0
		if err != nil || !won || next == nil {
			return err
		}
		nextID, err = r.insertRefresh(ctx, tx, next, access)
		return err
	})
	if err != nil {
		return false, err
	}
	if won && next != nil {
		next.ID = nextID
	}
	return won, nil
}

// purgeBatch 清理一批最多删多少行。
const purgeBatch = 1000

// deleteBatches 一批一批删掉 table 里满足 where (另外的条件, 可空) 且 column 早于 cutoff 的行, 早的先删, 每批各自提交, 到删完为止。
// 中途出错或 ctx 取消时返回已删的行数与错误, 重跑接着删。一条不限量的 DELETE 会锁住全部过期的行与它们之间的间隔,
// 期间登录与续期都等着, 还会互相死锁。table、column、where 是本包写死的文字。
func (c conn) deleteBatches(ctx context.Context, table, column, where string, cutoff int64) (int64, error) {
	query := c.d.deleteOldest(table, column, where)
	var total int64
	for {
		var n int64
		err := c.inTx(ctx, func(tx *sql.Tx) (err error) {
			n, err = c.execIn(ctx, tx, query, cutoff, purgeBatch)
			return err
		})
		if err != nil {
			return total, err // 这一批没提交, 一行都没删
		}
		total += n
		if n < purgeBatch {
			return total, nil
		}
	}
}

// deleteOldest 一批的 DELETE: MySQL / TiDB 有 LIMIT; SQLite 的 DELETE 默认不带 LIMIT, 先挑出行号。
func (d Dialect) deleteOldest(table, column, where string) string {
	if where != "" {
		where += " AND "
	}
	oldest := " WHERE " + where + column + " < ? ORDER BY " + column + " LIMIT ?"
	if d.returning {
		return "DELETE FROM " + table + " WHERE id IN (SELECT id FROM " + table + oldest + ")"
	}
	return "DELETE FROM " + table + oldest
}
