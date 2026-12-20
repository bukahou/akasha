package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// execQuerier *sql.DB 与 *sql.Tx 共有的两个方法。
type execQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// insertID 插入一行并交回数据库生成的编号: 认 RETURNING 的方言 (SQLite) 是 query + " RETURNING id" 一条语句,
// 否则 (MySQL) 用驱动交回的 LastInsertId (AUTO_INCREMENT 的列)。
func (d Dialect) insertID(ctx context.Context, q execQuerier, query string, args ...any) (int64, error) {
	if d.returning {
		var id int64
		err := q.QueryRowContext(ctx, d.bind(query+" RETURNING id"), args...).Scan(&id)
		return id, err
	}
	res, err := q.ExecContext(ctx, d.bind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// revokeActiveLocked RevokeActive 在不认 RETURNING 的方言上: 一个事务里先锁住还有效的那几行 (SELECT … FOR UPDATE),
// 再逐行写撤销时刻 (条件里仍带「还没撤销」), 交回写到了的行号。与 UPDATE … RETURNING 相同: 并发的撤销各自交回的行号
// 不重叠; 事务开始之后才插进来的新同意不在这一次之内。
func (r *Records) revokeActiveLocked(ctx context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	rows, err := tx.QueryContext(ctx, r.d.bind(`SELECT id FROM idp_consents
		WHERE user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL ORDER BY id FOR UPDATE`),
		string(userID), clientID, resource)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	var locked []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
		}
		locked = append(locked, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	rows.Close()
	var ids []int64
	for _, id := range locked {
		res, err := tx.ExecContext(ctx, r.d.bind(`UPDATE idp_consents SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`), unixFloor(at), id)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
		}
		if n > 0 {
			ids = append(ids, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	return ids, nil
}
