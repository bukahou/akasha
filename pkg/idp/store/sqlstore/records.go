package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Records store.Records 的 database/sql 实现: 授权码、refresh、pairwise 映射、同意记录。
// 表由 Dialect.Migrations(ComponentRecords) 的各步建出。每个方法一条语句, 或 (兑换、续期、撤销、按用户清除) 一个事务 (tx.go)。
// 另实现 store.UserGrantEraser 与 account.StableKeyTombstones (erasure.go)。
type Records struct{ grants }

var _ store.Records = (*Records)(nil)

// grants 授权记录与同意记录的读写: 两组表 (Records 与 MCPRecords) 的语句相同, 只有表名不同。
type grants struct {
	conn
	t grantTables
}

// grantTables 一组表的名字 (本包写死的文字, 不来自任何输入)。
type grantTables struct {
	codes, refreshes, consents string
	// access refresh 的表另登记着随机串访问令牌: 作废 refresh 时连它一起 (见 mcp_records.go)
	access bool
}

var recordsTables = grantTables{codes: "idp_auth_codes", refreshes: "idp_refresh_tokens", consents: "idp_consents"}

// NewRecords db 是应用打开的连接 (表已由应用的迁移建好)。
func NewRecords(db *sql.DB, d Dialect) (*Records, error) {
	c, err := newConn(db, d)
	if err != nil {
		return nil, err
	}
	return &Records{grants{conn: c, t: recordsTables}}, nil
}

// ---- 授权码 ----

const codeColumns = `id, code_hash, client_id, user_id, redirect_uri, scope, nonce, pkce_challenge, expires_at, consumed, auth_time, resource`

func (r *grants) InsertCode(ctx context.Context, ac *op.AuthCode) error {
	id, err := r.insert(ctx, `INSERT INTO `+r.t.codes+`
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

func (r *grants) FindCode(ctx context.Context, codeHash string) (*op.AuthCode, error) {
	var (
		ac       op.AuthCode
		userID   string
		expires  int64
		consumed int64
		authTime sql.NullInt64
	)
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT `+codeColumns+` FROM `+r.t.codes+` WHERE code_hash = ?`), codeHash).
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

func (r *grants) ExchangeCode(ctx context.Context, codeHash string, now time.Time, next *op.RefreshToken) (bool, error) {
	return r.exchange(ctx, codeHash, now, next, nil)
}

// exchange access 非 nil 时在同一个事务里一起登记。
func (r *grants) exchange(ctx context.Context, codeHash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	won, err := r.settle(ctx, r.t.settleCode(), codeHash, next, access, nil, unixFloor(now))
	if err != nil {
		return false, fmt.Errorf("sqlstore: 兑换授权码: %w", err)
	}
	return won, nil
}

// ---- refresh ----

const refreshColumns = `id, token_hash, family_id, user_id, client_id, scope, expires_at, revoked, replaced_at, auth_time, family_started_at, resource`

// insertRefresh 登记一张 refresh, 返回它的编号 (在兑换或续期的事务里)。access 非 nil 时是同一行里的另几列。
func (r *grants) insertRefresh(ctx context.Context, q execQuerier, rt *op.RefreshToken, access *op.AccessToken) (int64, error) {
	columns, marks := `token_hash, family_id, user_id, client_id, scope, expires_at, revoked, replaced_at, auth_time, family_started_at, resource`,
		`?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?`
	args := []any{rt.TokenHash, rt.FamilyID, string(rt.UserID), rt.ClientID, rt.Scope, unixFloor(rt.ExpiresAt), boolInt(rt.Revoked),
		nullableUnix(rt.ReplacedAt), nullableUnix(rt.AuthTime), nullableUnix(rt.FamilyStartedAt), rt.Resource}
	if access != nil {
		columns, marks = columns+`, `+accessColumns, marks+`, ?, ?, ?, ?`
		args = append(args, access.TokenHash, access.Scope, unixFloor(access.IssuedAt), unixFloor(access.ExpiresAt))
	}
	id, err := r.d.insertID(ctx, q, `INSERT INTO `+r.t.refreshes+` (`+columns+`) VALUES (`+marks+`)`, args...)
	if err != nil {
		return 0, fmt.Errorf("登记 refresh: %w", err)
	}
	return id, nil
}

func (r *grants) FindRefresh(ctx context.Context, tokenHash string) (*op.RefreshToken, error) {
	rt, err := scanRefresh(r.db.QueryRowContext(ctx, r.d.bind(`SELECT `+refreshColumns+` FROM `+r.t.refreshes+` WHERE token_hash = ?`), tokenHash))
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取 refresh: %w", err)
	}
	return rt, nil
}

// scanRefresh 读一行 (refreshColumns 加上 more 的各列); 没有返回 nil 与 nil。
func scanRefresh(row *sql.Row, more ...any) (*op.RefreshToken, error) {
	var (
		rt                          op.RefreshToken
		userID                      string
		expires, revoked            int64
		replaced, authTime, started sql.NullInt64
	)
	err := row.Scan(append([]any{&rt.ID, &rt.TokenHash, &rt.FamilyID, &userID, &rt.ClientID, &rt.Scope, &expires, &revoked, &replaced,
		&authTime, &started, &rt.Resource}, more...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rt.UserID, rt.ExpiresAt, rt.Revoked = account.UserID(userID), timeOf(expires), revoked != 0
	rt.ReplacedAt, rt.AuthTime, rt.FamilyStartedAt = timePtrOf(replaced), timePtrOf(authTime), timePtrOf(started)
	return &rt, nil
}

func (r *grants) RotateRefresh(ctx context.Context, oldHash string, now time.Time, next *op.RefreshToken) (bool, error) {
	return r.rotate(ctx, oldHash, now, next, nil)
}

// rotate access 非 nil 时在同一个事务里一起登记。
func (r *grants) rotate(ctx context.Context, oldHash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	sec := unixFloor(now)
	won, err := r.settle(ctx, r.t.settleRefresh(), oldHash, next, access, []any{sec}, sec)
	if err != nil {
		return false, fmt.Errorf("sqlstore: 续期: %w", err)
	}
	return won, nil
}

func (r *grants) RevokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	n, err := r.endRefreshes(ctx, refreshEnd{set: "revoked = 1", which: "family_id = ?", whichArgs: []any{familyID}, live: "revoked = 0"})
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 吊销令牌家族: %w", err)
	}
	return n, nil
}

func (r *grants) ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	sec := unixFloor(at)
	n, err := r.endRefreshes(ctx, expireRefreshes(sec, "family_id = ?", familyID))
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废令牌家族: %w", err)
	}
	return n, nil
}

func (r *grants) ExpireRefresh(ctx context.Context, tokenHash string, at time.Time) (int64, error) {
	sec := unixFloor(at)
	n, err := r.endRefreshes(ctx, expireRefreshes(sec, "token_hash = ?", tokenHash))
	if err != nil {
		return 0, fmt.Errorf("sqlstore: 作废 refresh: %w", err)
	}
	return n, nil
}

// PurgeExpired 三条 DELETE 互不相关, 各自分批、各自提交: 中途失败时, 下一轮会清掉剩下的。
// refresh 按有没有链的起点分两条, 用同一个索引 (family_started_at, expires_at)。
func (r *grants) PurgeExpired(ctx context.Context, before op.PurgeCutoffs) (codes, refreshes int64, err error) {
	codes, err = r.deleteBatches(ctx, r.t.codes, "expires_at", "", unixCeil(before.CodesExpired))
	if err != nil {
		return codes, 0, fmt.Errorf("sqlstore: 清理授权码: %w", err)
	}
	for _, d := range []struct {
		column, where string
		cutoff        time.Time
	}{
		{"family_started_at", "", before.RefreshFamiliesStarted},
		{"expires_at", "family_started_at IS NULL", before.UndatedRefreshesExpired},
	} {
		n, err := r.deleteBatches(ctx, r.t.refreshes, d.column, d.where, unixCeil(d.cutoff))
		refreshes += n
		if err != nil {
			return codes, refreshes, fmt.Errorf("sqlstore: 清理 refresh: %w", err)
		}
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
