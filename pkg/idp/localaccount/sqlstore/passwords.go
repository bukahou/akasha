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

// SavePassword 有旧口令时是一条带条件的 UPDATE; 没有旧口令时, 条件就是主键: 没有这一行才插得进去。
func (s *Store) SavePassword(ctx context.Context, userID account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	changed, must := nullableUnix(rec.ChangedAt), boolInt(rec.MustChange)
	// oldHash 为空时这一条匹配的是哈希为空的行 (本包不写这样的行, 应用搬数据时可能带进来): 它也算没有口令
	n, err := s.exec(ctx, `UPDATE idp_local_passwords SET password_hash = ?, must_change = ?, changed_at = ? WHERE user_id = ? AND password_hash = ?`,
		rec.Hash, must, changed, string(userID), oldHash)
	if err != nil {
		return false, wrap("写口令", err)
	}
	if n > 0 || oldHash != "" {
		return n > 0, nil
	}
	_, insertErr := s.exec(ctx, `INSERT INTO idp_local_passwords (user_id, password_hash, must_change, changed_at) VALUES (?, ?, ?, ?)`,
		string(userID), rec.Hash, must, changed)
	if insertErr == nil {
		return true, nil
	}
	// 各驱动报主键冲突的方式不同, 不认错误的样子: 插不进去时看这一行在不在。在 = 已经有口令 (正是自己写的那一份时算写成了:
	// 提交之后连接断了); 不在 = 别的故障, 原样返回
	existing, err := s.LoadPassword(ctx, userID)
	if err != nil || existing.Hash == "" {
		return false, wrap("写口令", insertErr)
	}
	return existing.Hash == rec.Hash, nil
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
