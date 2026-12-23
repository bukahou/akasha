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

// 注销用的三样: 停用与删用户 (account.Eraser, 在 Accounts 上); 按用户清协议状态 (store.UserGrantEraser)、稳定键的墓碑
// (account.StableKeyTombstones), 在 Records 上, 表与索引在 Records 的第 2 步。

var (
	_ account.Eraser              = (*Accounts)(nil)
	_ store.UserGrantEraser       = (*Records)(nil)
	_ account.StableKeyTombstones = (*Records)(nil)
)

// MarkDeleting 注销的第一步: 停用这个账号 (之后 GetUserByID 给出的 Enabled 为 false)。账号不存在时返回 nil (注销重跑会走到这里)。
//
// 与 SetEnabled 共用 enabled 一列, 「正在注销」与「停用」分不开: 注销停在后面某一步时, 应用的管理功能把它重新启用, 它就又能用了
// (用户行与上游身份都还在, 应用在 DeleteHooks 里删掉的东西回不来)。所以注销没做完的账号要接着重跑, 不要重新启用; 要把两种状态
// 分开的应用自己实现 account.Store 与 account.Eraser。
func (a *Accounts) MarkDeleting(ctx context.Context, userID account.UserID) error {
	if _, err := a.exec(ctx, `UPDATE idp_users SET enabled = 0, updated_at = ? WHERE id = ?`,
		unixFloor(time.Now()), string(userID)); err != nil {
		return fmt.Errorf("sqlstore: 注销时停用账号: %w", err)
	}
	return nil
}

// DeleteUser 用户的全部上游身份与用户行在一个事务里删: 要么都删, 要么都在。账号不存在时返回 nil。
func (a *Accounts) DeleteUser(ctx context.Context, userID account.UserID) error {
	err := a.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := a.execIn(ctx, tx, `DELETE FROM idp_identities WHERE user_id = ?`, string(userID)); err != nil {
			return fmt.Errorf("上游身份: %w", err)
		}
		_, err := a.execIn(ctx, tx, `DELETE FROM idp_users WHERE id = ?`, string(userID))
		return err
	})
	if err != nil {
		return fmt.Errorf("sqlstore: 删用户: %w", err)
	}
	return nil
}

// EraseUserGrants 授权码、refresh、同意记录与 pairwise 映射。
func (r *Records) EraseUserGrants(ctx context.Context, userID account.UserID) error {
	return r.eraseUser(ctx, userID, "idp_pairwise_subs")
}

// eraseUser 按用户编号删这一组表与 more 里的行 (每张表在 user_id 上都有索引)。同意记录平时不删行, 注销是唯一的例外。
// 几张表的 DELETE 放在一个事务里: 要么全删, 要么一行不动 (失败之后注销从头再跑)。
// 顺序与 ExpireGrant 一致, 也是全仓锁表的顺序 (见 op.GrantRecords): 反过来, 撤销与注销会互相死锁。
func (r *grants) eraseUser(ctx context.Context, userID account.UserID, more ...string) error {
	if userID == "" {
		return errEmptyUserID
	}
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		for _, table := range append([]string{r.t.codes, r.t.refreshes, r.t.consents}, more...) {
			if _, err := r.execIn(ctx, tx, `DELETE FROM `+table+` WHERE user_id = ?`, string(userID)); err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
		}
		return nil
	})
	if err != nil {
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
