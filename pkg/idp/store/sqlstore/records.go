package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Records store.Records 的 database/sql 实现: 授权码、refresh、pairwise 映射、同意记录。
// 表由 Dialect.Migrations(ComponentRecords) 的各步建出。每个方法一条语句 (ExpireGrant 两条, 放在一个事务里)。
// 另实现 store.UserGrantEraser 与 account.StableKeyTombstones (erasure.go)。
type Records struct {
	db *sql.DB
	d  Dialect
}

var _ store.Records = (*Records)(nil)

// NewRecords db 是应用打开的连接 (表已由应用的迁移建好)。
func NewRecords(db *sql.DB, d Dialect) (*Records, error) {
	if db == nil {
		return nil, errNoDB
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return &Records{db: db, d: d}, nil
}

func (r *Records) exec(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := r.db.ExecContext(ctx, r.d.bind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---- 授权码 ----

const codeColumns = `id, code_hash, client_id, user_id, redirect_uri, scope, nonce, pkce_challenge, expires_at, consumed, auth_time, resource`

func (r *Records) InsertCode(ctx context.Context, ac *op.AuthCode) error {
	id, err := r.d.insertID(ctx, r.db, `INSERT INTO idp_auth_codes
		(code_hash, client_id, user_id, redirect_uri, scope, nonce, pkce_challenge, expires_at, consumed, auth_time, resource)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ac.CodeHash, ac.ClientID, string(ac.UserID), ac.RedirectURI, ac.Scope, ac.Nonce, ac.PKCEChallenge,
		unixFloor(ac.ExpiresAt), boolInt(ac.Consumed), nullableUnix(ac.AuthTime), ac.Resource,
	)
	if err != nil {
		return fmt.Errorf("sqlstore: 登记授权码: %w", err)
	}
	ac.ID = id
	return nil
}

func (r *Records) FindCode(ctx context.Context, codeHash string) (*op.AuthCode, error) {
	var (
		ac       op.AuthCode
		userID   string
		expires  int64
		consumed int64
		authTime sql.NullInt64
	)
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT `+codeColumns+` FROM idp_auth_codes WHERE code_hash = ?`), codeHash).
		Scan(&ac.ID, &ac.CodeHash, &ac.ClientID, &userID, &ac.RedirectURI, &ac.Scope, &ac.Nonce, &ac.PKCEChallenge,
			&expires, &consumed, &authTime, &ac.Resource)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取授权码: %w", err)
	}
	ac.UserID, ac.ExpiresAt, ac.Consumed, ac.AuthTime = account.UserID(userID), timeOf(expires), consumed != 0, timePtrOf(authTime)
	return &ac, nil
}

// ConsumeCodeIfFresh 判断 (未用过、未过期) 与标记在同一条 UPDATE 里: 并发时只有一个命中这一行。
func (r *Records) ConsumeCodeIfFresh(ctx context.Context, codeHash string, now time.Time) (bool, error) {
	n, err := r.exec(ctx, `UPDATE idp_auth_codes SET consumed = 1 WHERE code_hash = ? AND consumed = 0 AND expires_at > ?`,
		codeHash, unixFloor(now))
	if err != nil {
		return false, fmt.Errorf("sqlstore: 消费授权码: %w", err)
	}
	return n > 0, nil
}

// ---- refresh ----

const refreshColumns = `id, token_hash, family_id, user_id, client_id, scope, expires_at, revoked, auth_time, family_started_at, resource`

func (r *Records) InsertRefresh(ctx context.Context, rt *op.RefreshToken) error {
	id, err := r.d.insertID(ctx, r.db, `INSERT INTO idp_refresh_tokens
		(token_hash, family_id, user_id, client_id, scope, expires_at, revoked, auth_time, family_started_at, resource)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rt.TokenHash, rt.FamilyID, string(rt.UserID), rt.ClientID, rt.Scope, unixFloor(rt.ExpiresAt), boolInt(rt.Revoked),
		nullableUnix(rt.AuthTime), nullableUnix(rt.FamilyStartedAt), rt.Resource,
	)
	if err != nil {
		return fmt.Errorf("sqlstore: 登记 refresh: %w", err)
	}
	rt.ID = id
	return nil
}

func (r *Records) FindRefresh(ctx context.Context, tokenHash string) (*op.RefreshToken, error) {
	var (
		rt                op.RefreshToken
		userID            string
		expires, revoked  int64
		authTime, started sql.NullInt64
	)
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT `+refreshColumns+` FROM idp_refresh_tokens WHERE token_hash = ?`), tokenHash).
		Scan(&rt.ID, &rt.TokenHash, &rt.FamilyID, &userID, &rt.ClientID, &rt.Scope, &expires, &revoked, &authTime, &started, &rt.Resource)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取 refresh: %w", err)
	}
	rt.UserID, rt.ExpiresAt, rt.Revoked = account.UserID(userID), timeOf(expires), revoked != 0
	rt.AuthTime, rt.FamilyStartedAt = timePtrOf(authTime), timePtrOf(started)
	return &rt, nil
}

// RevokeRefreshIfActive 同 ConsumeCodeIfFresh: 判断与标记是同一条 UPDATE。
func (r *Records) RevokeRefreshIfActive(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	n, err := r.exec(ctx, `UPDATE idp_refresh_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0 AND expires_at > ?`,
		tokenHash, unixFloor(now))
	if err != nil {
		return false, fmt.Errorf("sqlstore: 吊销 refresh: %w", err)
	}
	return n > 0, nil
}

func (r *Records) RevokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	n, err := r.exec(ctx, `UPDATE idp_refresh_tokens SET revoked = 1 WHERE family_id = ? AND revoked = 0`, familyID)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 吊销令牌家族: %w", err)
	}
	return n, nil
}

func (r *Records) ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	sec := unixFloor(at)
	n, err := r.exec(ctx, `UPDATE idp_refresh_tokens SET expires_at = ? WHERE family_id = ? AND revoked = 0 AND expires_at > ?`,
		sec, familyID, sec)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废令牌家族: %w", err)
	}
	return n, nil
}

func (r *Records) ExpireRefresh(ctx context.Context, tokenHash string, at time.Time) (int64, error) {
	sec := unixFloor(at)
	n, err := r.exec(ctx, `UPDATE idp_refresh_tokens SET expires_at = ? WHERE token_hash = ? AND revoked = 0 AND expires_at > ?`,
		sec, tokenHash, sec)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废 refresh: %w", err)
	}
	return n, nil
}

// ExpireGrant 两条 UPDATE 在一个事务里: 撤销同意时 refresh 与授权码一起作废, 不会只作废一半。
// 资源列不可空, 空串就是 "普通登录", 不需要另认 NULL。
func (r *Records) ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error) {
	sec := unixFloor(now)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	res, err := tx.ExecContext(ctx, r.d.bind(`UPDATE idp_refresh_tokens SET expires_at = ?
		WHERE user_id = ? AND client_id = ? AND resource = ? AND revoked = 0 AND expires_at > ?`),
		sec, string(userID), clientID, resource, sec)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权的 refresh: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权的 refresh: %w", err)
	}
	if _, err := tx.ExecContext(ctx, r.d.bind(`UPDATE idp_auth_codes SET expires_at = ?
		WHERE user_id = ? AND client_id = ? AND resource = ? AND consumed = 0 AND expires_at > ?`),
		sec, string(userID), clientID, resource, sec); err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权的授权码: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("sqlstore: 作废授权: %w", err)
	}
	return n, nil
}

// PurgeExpired 两条 DELETE 互不相关, 不放进一个事务: 前一条成功、后一条失败时, 下一轮会清掉剩下的。
// 只删过期时刻早于截止时刻的行 (等于截止时刻的不删)。
func (r *Records) PurgeExpired(ctx context.Context, codesBefore, refreshesBefore time.Time) (codes, refreshes int64, err error) {
	codes, err = r.exec(ctx, `DELETE FROM idp_auth_codes WHERE expires_at < ?`, unixCeil(codesBefore))
	if err != nil {
		return 0, 0, fmt.Errorf("sqlstore: 清理授权码: %w", err)
	}
	refreshes, err = r.exec(ctx, `DELETE FROM idp_refresh_tokens WHERE expires_at < ?`, unixCeil(refreshesBefore))
	if err != nil {
		return codes, 0, fmt.Errorf("sqlstore: 清理 refresh: %w", err)
	}
	return codes, refreshes, nil
}

// ---- pairwise 映射 ----

// RecordPairwiseSub 已有的映射不覆盖、不报错: 交给数据库 (SQLite 的 ON CONFLICT DO NOTHING、MySQL 的空更新;
// 先查后插在并发下会撞主键)。
func (r *Records) RecordPairwiseSub(ctx context.Context, clientID, sub string, userID account.UserID) error {
	if _, err := r.exec(ctx, r.d.recordPairwise, clientID, sub, string(userID), unixFloor(time.Now())); err != nil {
		return fmt.Errorf("sqlstore: 登记 pairwise 映射: %w", err)
	}
	return nil
}

func (r *Records) LookupPairwiseSub(ctx context.Context, clientID, sub string) (account.UserID, error) {
	var userID string
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT user_id FROM idp_pairwise_subs WHERE client_id = ? AND sub = ?`), clientID, sub).
		Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("sqlstore: 反查 pairwise 映射: %w", err)
	}
	return account.UserID(userID), nil
}

// ---- 同意记录 ----

// Insert 新开一行。CreatedAt 为零值时用现在 (写回 rec)。
func (r *Records) Insert(ctx context.Context, rec *consent.Record) error {
	created := rec.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	created = timeOf(unixFloor(created))
	id, err := r.d.insertID(ctx, r.db, `INSERT INTO idp_consents (user_id, client_id, resource, scope, created_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		string(rec.UserID), rec.ClientID, rec.Resource, rec.Scope, unixFloor(created), nullableUnix(rec.RevokedAt),
	)
	if err != nil {
		return fmt.Errorf("sqlstore: 记下同意: %w", err)
	}
	rec.ID = id
	rec.CreatedAt = created
	return nil
}

const consentColumns = `id, user_id, client_id, resource, scope, created_at, revoked_at`

func (r *Records) ActiveFor(ctx context.Context, userID account.UserID, clientID, resource string) ([]consent.Record, error) {
	return r.consents(ctx, `SELECT `+consentColumns+` FROM idp_consents
		WHERE user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL ORDER BY created_at, id`,
		string(userID), clientID, resource)
}

func (r *Records) ListActive(ctx context.Context, userID account.UserID) ([]consent.Record, error) {
	return r.consents(ctx, `SELECT `+consentColumns+` FROM idp_consents
		WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at, id`, string(userID))
}

// RevokeActive 一条 UPDATE … RETURNING: 写撤销时刻并交回被撤销的行号, 两步之间不会有别人插进来。
// 不认 RETURNING 的方言 (MySQL) 见 revokeActiveLocked。不删行。
func (r *Records) RevokeActive(ctx context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	if !r.d.returning {
		return r.revokeActiveLocked(ctx, userID, clientID, resource, at)
	}
	rows, err := r.db.QueryContext(ctx, r.d.bind(`UPDATE idp_consents SET revoked_at = ?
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

func (r *Records) consents(ctx context.Context, query string, args ...any) ([]consent.Record, error) {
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
