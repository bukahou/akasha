package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 计数 (idp_local_counters): 主键 (维, 键)。自增与读回在同一个原子区间 (writeThenRead): 门面按「本次自增之后」的值
// 给并发的请求排先后, 「自增之后再查一次」会读到别人的自增。

// 键列的宽度是 localaccount.MaxCounterKeyBytes: 门面交来的键不会更长; 直接调用本存储的长键照样换成同一个摘要
// (localaccount.BoundCounterKey)。

func (s *Store) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	var n, first, last int64
	err := s.db.QueryRowContext(ctx, `SELECT fail_count, first_fail_at, last_fail_at FROM idp_local_counters
		WHERE dimension = ? AND counter_key = ?`, string(dim), localaccount.BoundCounterKey(key)).Scan(&n, &first, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.CounterState{}, nil
	}
	if err != nil {
		return localaccount.CounterState{}, wrap("读计数", err)
	}
	return localaccount.CounterState{Count: int(n), FirstFailAt: timeOf(first), LastFailAt: timeOf(last)}, nil
}

func (s *Store) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time) (localaccount.CounterState, error) {
	k, at := localaccount.BoundCounterKey(key), unixFloor(now)
	var n, first, last int64
	wrote, err := s.writeThenRead(ctx, s.d.q.bumpCounter, s.d.upsertArgs([]any{string(dim), k, at, at}, at),
		"fail_count, first_fail_at, last_fail_at", "FROM idp_local_counters WHERE dimension = ? AND counter_key = ?",
		[]any{string(dim), k}, &n, &first, &last)
	if err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	if !wrote {
		return localaccount.CounterState{}, wrap("计数", errors.New("插入或更新没有影响任何行"))
	}
	return localaccount.CounterState{Count: int(n), FirstFailAt: timeOf(first), LastFailAt: timeOf(last)}, nil
}

func (s *Store) ResetCounter(ctx context.Context, dim localaccount.CounterDimension, key string) error {
	if _, err := s.exec(ctx, `DELETE FROM idp_local_counters WHERE dimension = ? AND counter_key = ?`, string(dim), localaccount.BoundCounterKey(key)); err != nil {
		return wrap("清零计数", err)
	}
	return nil
}

func (s *Store) PurgeCounters(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_counters WHERE last_fail_at < ?`, unixCeil(before))
	if err != nil {
		return 0, wrap("清理计数", err)
	}
	return n, nil
}
