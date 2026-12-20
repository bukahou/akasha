package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// 流程状态 (idp_local_flows)。取出是「读 → 按读到的 nonce 删」: 删到了才算取到 (并发取同一个键只有一方删得到;
// 取出之后同键又放回去的新值 nonce 不同, 慢的那一方删不到它)。两种方言写法相同, 不要事务。

func (s *Store) PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	nonce, expires := newID(), unixFloor(s.now().Add(ttl))
	if value == nil {
		value = []byte{}
	}
	if _, err := s.exec(ctx, s.d.q.putFlow, s.d.upsertArgs([]any{key, value, nonce, expires}, value, nonce, expires)...); err != nil {
		return wrap("写流程状态", err)
	}
	return nil
}

func (s *Store) TakeFlow(ctx context.Context, key string) ([]byte, bool, error) {
	var (
		value   []byte
		nonce   string
		expires int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT value, nonce, expires_at FROM idp_local_flows WHERE flow_key = ?`, key).
		Scan(&value, &nonce, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, wrap("取流程状态", err)
	}
	n, err := s.exec(ctx, `DELETE FROM idp_local_flows WHERE flow_key = ? AND nonce = ?`, key, nonce)
	if err != nil {
		return nil, false, wrap("取流程状态", err)
	}
	// 别人先删到了, 或已过期 (过期的照样删掉)
	if n == 0 || expires <= unixFloor(s.now()) {
		return nil, false, nil
	}
	return value, true, nil
}

func (s *Store) PurgeFlows(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_flows WHERE expires_at < ?`, unixCeil(before))
	if err != nil {
		return 0, wrap("清理流程状态", err)
	}
	return n, nil
}
