package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 计数 (idp_local_counters): 主键 (维, 键)。衰减、自增与读回在同一个原子区间 (upsertThenRead): 门面按「本次自增之后」的值
// 给并发的请求排先后, 「自增之后再查一次」会读到别人的自增。

// 键列的宽度是 localaccount.MaxCounterKeyBytes: 门面交来的键不会更长; 直接调用本存储的长键照样换成同一个摘要
// (localaccount.BoundCounterKey)。

func (s *Store) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	var n, first, from int64
	err := s.db.QueryRowContext(ctx, `SELECT fail_count, first_fail_at, decay_from FROM idp_local_counters
		WHERE dimension = ? AND counter_key = ?`, string(dim), localaccount.BoundCounterKey(key)).Scan(&n, &first, &from)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.CounterState{}, nil
	}
	if err != nil {
		return localaccount.CounterState{}, wrap("读计数", err)
	}
	return localaccount.CounterState{Count: int(n), FirstFailAt: timeOf(first), DecayFrom: timeOf(from)}, nil
}

func (s *Store) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	if err := decay.Validate(); err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	k, at := localaccount.BoundCounterKey(key), unixFloor(now)
	query, args := s.d.q.bumpCounter, s.d.upsertArgs([]any{string(dim), k, at, at}, at)
	if decay != (localaccount.CounterDecay{}) {
		query, args = s.d.q.bumpDecaying, decayingArgs(string(dim), k, at, decay)
	}
	var n, first, from int64
	if err := s.upsertThenRead(ctx, query, args, "fail_count, first_fail_at, decay_from",
		"FROM idp_local_counters WHERE dimension = ? AND counter_key = ?", []any{string(dim), k}, &n, &first, &from); err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	return localaccount.CounterState{Count: int(n), FirstFailAt: timeOf(first), DecayFrom: timeOf(from)}, nil
}

// decayingArgs 带衰减的计数语句 (bumpDecaying) 的参数, 两种方言同一个次序: 插入的四个值; 次数 (封顶、封顶、此刻、间隔);
// 起点 (此刻、间隔、间隔)。
func decayingArgs(dim, key string, at int64, decay localaccount.CounterDecay) []any {
	interval, ceiling := int64(decay.Interval/time.Second), int64(decay.Ceiling)
	return []any{dim, key, at, at, ceiling, ceiling, at, interval, at, interval, interval}
}

func (s *Store) ResetCounter(ctx context.Context, dim localaccount.CounterDimension, key string) error {
	if _, err := s.exec(ctx, `DELETE FROM idp_local_counters WHERE dimension = ? AND counter_key = ?`, string(dim), localaccount.BoundCounterKey(key)); err != nil {
		return wrap("清零计数", err)
	}
	return nil
}

func (s *Store) PurgeCounters(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_counters WHERE decay_from < ?`, unixCeil(before))
	if err != nil {
		return 0, wrap("清理计数", err)
	}
	return n, nil
}
