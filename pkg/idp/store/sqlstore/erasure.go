package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// 注销用的两样: 按用户清协议状态 (store.UserGrantEraser)、稳定键的墓碑 (account.StableKeyTombstones)。
// 表与索引在 Records 的第 2 步。

var (
	_ store.UserGrantEraser       = (*Records)(nil)
	_ account.StableKeyTombstones = (*Records)(nil)
)

// userGrantTables 按用户编号删行的表 (每张表在 user_id 上都有索引)。同意记录平时不删行, 注销是唯一的例外。
var userGrantTables = []string{"idp_auth_codes", "idp_refresh_tokens", "idp_consents", "idp_pairwise_subs"}

// EraseUserGrants 四张表的 DELETE 放在一个事务里: 要么全删, 要么一行不动 (失败之后注销从头再跑)。
func (r *Records) EraseUserGrants(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errEmptyUserID
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlstore: 清除用户的协议状态: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	for _, table := range userGrantTables {
		if _, err := tx.ExecContext(ctx, r.d.bind(`DELETE FROM `+table+` WHERE user_id = ?`), string(userID)); err != nil {
			return fmt.Errorf("sqlstore: 清除用户的协议状态 (%s): %w", table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlstore: 清除用户的协议状态: %w", err)
	}
	return nil
}

// errEmptyUserID 用户编号为空: 不能变成「删掉所有编号为空的行」。
var errEmptyUserID = errors.New("sqlstore: 用户编号为空")

// errBadDigest 墓碑的键不是 StableKeyDigest 的形状 (64 个十六进制字符)。
var errBadDigest = errors.New("sqlstore: 墓碑的键不是 64 个字符的摘要")

// BuryStableKey 已有时什么都不做 (SQLite 的 ON CONFLICT DO NOTHING、MySQL 的空更新; 不先查后插)。
func (r *Records) BuryStableKey(ctx context.Context, digest string, at time.Time) error {
	if len(digest) != stableKeyDigestLen {
		return errBadDigest
	}
	if _, err := r.exec(ctx, r.d.buryStableKey, digest, unixFloor(at)); err != nil {
		return fmt.Errorf("sqlstore: 记下注销的稳定键: %w", err)
	}
	return nil
}

// StableKeyBuried 按主键查。
func (r *Records) StableKeyBuried(ctx context.Context, digest string) (bool, error) {
	var one int
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT 1 FROM idp_stable_key_tombstones WHERE key_digest = ?`), digest).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("sqlstore: 查注销的稳定键: %w", err)
	}
	return true, nil
}

// stableKeyDigestLen account.StableKeyDigest 的长度。
const stableKeyDigestLen = 64
