package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 作废 refresh 与整个授权: 两组表共用。登记着访问令牌的那一组, 作废 refresh 时连访问令牌一起。

// refreshEnd 作废一批 refresh: UPDATE 表 SET set WHERE which AND live。
type refreshEnd struct {
	set       string
	setArgs   []any
	which     string // 哪一批 (不看还有没有效)
	whichArgs []any
	live      string // 其中还有效的
	liveArgs  []any
}

// expireRefreshes 让 which 说的那一批里还有效的在 sec 过期。
func expireRefreshes(sec int64, which string, whichArgs ...any) refreshEnd {
	return refreshEnd{set: "expires_at = ?", setArgs: []any{sec}, which: which, whichArgs: whichArgs,
		live: "revoked = 0 AND expires_at > ?", liveArgs: []any{sec}}
}

// endRefreshes 作废一批 refresh, 返回条数。表里登记着访问令牌时是一个事务: 另一条 UPDATE 作废这一批的访问令牌,
// 包括已经换掉的行上的。
func (r *grants) endRefreshes(ctx context.Context, e refreshEnd) (n int64, err error) {
	if !r.t.access {
		return r.exec(ctx, e.query(r.t.refreshes), e.args()...)
	}
	err = r.inTx(ctx, func(tx *sql.Tx) (err error) {
		n, err = r.endRefreshesIn(ctx, tx, e)
		return err
	})
	return n, err
}

// endRefreshesIn 同 endRefreshes, 在调用方的事务里。
func (r *grants) endRefreshesIn(ctx context.Context, tx *sql.Tx, e refreshEnd) (int64, error) {
	n, err := r.execIn(ctx, tx, e.query(r.t.refreshes), e.args()...)
	if err != nil || !r.t.access {
		return n, err
	}
	_, err = r.execIn(ctx, tx, `UPDATE `+r.t.refreshes+` SET access_expires_at = 0 WHERE `+e.which+` AND access_expires_at > 0`, e.whichArgs...)
	return n, err
}

func (e refreshEnd) query(table string) string {
	return `UPDATE ` + table + ` SET ` + e.set + ` WHERE ` + e.which + ` AND ` + e.live
}

func (e refreshEnd) args() []any { return slices.Concat(e.setArgs, e.whichArgs, e.liveArgs) }

// ExpireGrant 见 expireGrants。资源列不可空, 空串就是 "普通登录", 不需要另认 NULL。
func (r *grants) ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error) {
	return r.expireGrants(ctx, unixFloor(now), "user_id = ? AND client_id = ? AND resource = ?", string(userID), clientID, resource)
}

// ExpireClient 见 op.ClientExpirer: 与 ExpireGrant 同一个事务, 只是按 client_id 挑。
func (r *grants) ExpireClient(ctx context.Context, clientID string, now time.Time) (int64, error) {
	return r.expireGrants(ctx, unixFloor(now), "client_id = ?", clientID)
}

// expireGrants which 说的那些授权: 没兑换的授权码与还有效的 refresh 在 sec 过期, 返回 refresh 的条数。
//
// 在一个事务里: 撤销同意时授权码与 refresh 一起作废, 不会只作废一半。先授权码、后 refresh: 正在兑换的那张授权码上有行锁,
// 等到它时兑换已经提交, 接着扫 refresh 就看得见它登记的那一张。
func (r *grants) expireGrants(ctx context.Context, sec int64, which string, whichArgs ...any) (int64, error) {
	var expired int64
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := r.execIn(ctx, tx, `UPDATE `+r.t.codes+` SET expires_at = ? WHERE `+which+` AND consumed = 0 AND expires_at > ?`,
			slices.Concat([]any{sec}, whichArgs, []any{sec})...); err != nil {
			return fmt.Errorf("授权码: %w", err)
		}
		n, err := r.endRefreshesIn(ctx, tx, expireRefreshes(sec, which, whichArgs...))
		if err != nil {
			return fmt.Errorf("refresh: %w", err)
		}
		expired = n
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权: %w", err)
	}
	return expired, nil
}
