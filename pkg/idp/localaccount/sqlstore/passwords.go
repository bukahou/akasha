package sqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 口令 (idp_local_passwords): 一个账号一行, 没有口令 = 没有这一行。只给没有自己口令列的应用;
// 已有口令列的应用自己实现 localaccount.PasswordStore。

func (s *Store) LoadPassword(ctx context.Context, userID account.UserID) (localaccount.PasswordRecord, error) {
	var (
		rec        localaccount.PasswordRecord
		mustChange int64
		changed    sql.NullInt64
	)
	// 空编号照样查一次 (查不到): 登录名找不到人时门面也调它, 调用与耗时不随账号在不在而变
	err := s.db.QueryRowContext(ctx, `SELECT password_hash, must_change, changed_at FROM idp_local_passwords WHERE user_id = ?`,
		string(userID)).Scan(&rec.Hash, &mustChange, &changed)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.PasswordRecord{}, nil
	}
	if err != nil {
		return localaccount.PasswordRecord{}, wrap("读口令", err)
	}
	rec.MustChange, rec.ChangedAt = mustChange != 0, timeOrZero(changed)
	return rec, nil
}

func (s *Store) SavePassword(ctx context.Context, userID account.UserID, rec localaccount.PasswordRecord) error {
	changed, must := nullableUnix(rec.ChangedAt), boolInt(rec.MustChange)
	if _, err := s.exec(ctx, s.d.q.savePassword,
		s.d.upsertArgs([]any{string(userID), rec.Hash, must, changed}, rec.Hash, must, changed)...); err != nil {
		return wrap("写口令", err)
	}
	return nil
}

// UpgradePasswordHash 一条带条件的 UPDATE: 存的仍是旧哈希才换 (并发的改口令、去掉口令不会被旧口令覆盖回去)。
func (s *Store) UpgradePasswordHash(ctx context.Context, userID account.UserID, oldHash, newHash string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE idp_local_passwords SET password_hash = ? WHERE user_id = ? AND password_hash = ?`,
		newHash, string(userID), oldHash)
	if err != nil {
		return false, wrap("升级口令哈希", err)
	}
	return n > 0, nil
}

func (s *Store) RemovePassword(ctx context.Context, userID account.UserID) error {
	if _, err := s.exec(ctx, `DELETE FROM idp_local_passwords WHERE user_id = ?`, string(userID)); err != nil {
		return wrap("去掉口令", err)
	}
	return nil
}
