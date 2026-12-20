package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// 吊销纪元 (idp_local_epochs): 每个用户一行, 空键是全站纪元。只前进: 写入带条件 (SQLite 的 DO UPDATE … WHERE,
// MySQL 的 GREATEST), 并发的推进不会把纪元往回拨。存的时刻向上取整到秒: 不足一秒的纪元宁可多吊销那一秒里签发的令牌。

func (s *Store) LoadEpoch(ctx context.Context, key string) (time.Time, bool, error) {
	var epoch int64
	err := s.db.QueryRowContext(ctx, `SELECT epoch FROM idp_local_epochs WHERE epoch_key = ?`, key).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, wrap("读吊销纪元", err)
	}
	return timeOf(epoch), true, nil
}

func (s *Store) AdvanceEpoch(ctx context.Context, key string, epoch time.Time) error {
	e := unixCeil(epoch)
	if _, err := s.exec(ctx, s.d.q.advanceEpoch, s.d.upsertArgs([]any{key, e}, e)...); err != nil {
		return wrap("推进吊销纪元", err)
	}
	return nil
}

func (s *Store) PurgeEpochs(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_epochs WHERE epoch < ?`, unixCeil(before))
	if err != nil {
		return 0, wrap("清理吊销纪元", err)
	}
	return n, nil
}
