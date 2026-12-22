package sqlstore

import (
	"context"
	"database/sql"
	"time"
)

// 可能动很多行的写 (清理、吊销全部会话) 分批做, 每批独立提交: 一条不限量的语句一次锁住全部过期的行与它们之间的间隔,
// 期间写同一张表的请求 (登录计数) 都等着它, 还会互相死锁。

// batchRows 一批最多动多少行。
const batchRows = 1000

// deleteBefore 一批一批地删掉 table 里 column 早于 before 的行 (早的先删), 到删完为止。中途出错或 ctx 取消时返回已删的行数与
// 错误, 已删的不恢复; 重跑接着删。table、column 是本包写死的名字。
func (s *Store) deleteBefore(ctx context.Context, table, column string, before time.Time) (int64, error) {
	query, cutoff := s.d.deleteOldest(table, column), unixCeil(before)
	var total int64
	for {
		n, err := s.execReadCommitted(ctx, query, cutoff, batchRows)
		total += n
		if err != nil {
			return total, err
		}
		if n < batchRows {
			return total, nil
		}
	}
}

// execReadCommitted 一条自成一个事务的写, 隔离级别是读已提交 (只锁动到的行, 不锁之间的间隔; SQLite 没有这一层, 直接执行)。
func (s *Store) execReadCommitted(ctx context.Context, query string, args ...any) (int64, error) {
	if s.d.returning {
		return s.exec(ctx, query, args...)
	}
	var n int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		n = 0
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err // 没提交, 一行都没动
	}
	return n, nil
}
