package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// 同意记录 (consent.Store): 两组表共用。

// Insert 新开一行。CreatedAt 为零值时用现在 (写回 rec)。
func (r *grants) Insert(ctx context.Context, rec *consent.Record) error {
	return r.insertConsent(ctx, rec, "")
}

// insertConsent claimedName 非空时一起存 (只有登记着访问令牌的那组表有这一列)。
func (r *grants) insertConsent(ctx context.Context, rec *consent.Record, claimedName string) error {
	created := rec.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	created = timeOf(unixFloor(created))
	columns, marks := `user_id, client_id, resource, scope, created_at, revoked_at`, `?, ?, ?, ?, ?, ?`
	args := []any{string(rec.UserID), rec.ClientID, rec.Resource, rec.Scope, unixFloor(created), nullableUnix(rec.RevokedAt)}
	if claimedName != "" {
		columns, marks, args = columns+`, claimed_name`, marks+`, ?`, append(args, claimedName)
	}
	id, err := r.insert(ctx, `INSERT INTO `+r.t.consents+` (`+columns+`) VALUES (`+marks+`)`, args...)
	if err != nil {
		return fmt.Errorf("sqlstore: 记下同意: %w", err)
	}
	rec.ID = id
	rec.CreatedAt = created
	return nil
}

const consentColumns = `id, user_id, client_id, resource, scope, created_at, revoked_at`

func (r *grants) ActiveFor(ctx context.Context, userID account.UserID, clientID, resource string) ([]consent.Record, error) {
	return r.consents(ctx, `SELECT `+consentColumns+` FROM `+r.t.consents+`
		WHERE user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL ORDER BY created_at, id`,
		string(userID), clientID, resource)
}

func (r *grants) ListActive(ctx context.Context, userID account.UserID) ([]consent.Record, error) {
	return r.consents(ctx, `SELECT `+consentColumns+` FROM `+r.t.consents+`
		WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at, id`, string(userID))
}

// RevokeActive 一条 UPDATE … RETURNING: 写撤销时刻并交回被撤销的行号, 两步之间不会有别人插进来。
// 不认 RETURNING 的方言 (MySQL) 见 revokeActiveLocked。不删行。
func (r *grants) RevokeActive(ctx context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	if !r.d.returning {
		return r.revokeActiveLocked(ctx, userID, clientID, resource, at)
	}
	rows, err := r.db.QueryContext(ctx, r.d.bind(`UPDATE `+r.t.consents+` SET revoked_at = ?
		WHERE user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL RETURNING id`),
		unixFloor(at), string(userID), clientID, resource)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: 撤销同意: %w", err)
	}
	return ids, nil
}

func (r *grants) consents(ctx context.Context, query string, args ...any) ([]consent.Record, error) {
	rows, err := r.db.QueryContext(ctx, r.d.bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取同意记录: %w", err)
	}
	defer rows.Close()
	var out []consent.Record
	for rows.Next() {
		var (
			rec     consent.Record
			userID  string
			created int64
			revoked sql.NullInt64
		)
		if err := rows.Scan(&rec.ID, &userID, &rec.ClientID, &rec.Resource, &rec.Scope, &created, &revoked); err != nil {
			return nil, fmt.Errorf("sqlstore: 取同意记录: %w", err)
		}
		rec.UserID, rec.CreatedAt, rec.RevokedAt = account.UserID(userID), timeOf(created), timePtrOf(revoked)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: 取同意记录: %w", err)
	}
	return out, nil
}
