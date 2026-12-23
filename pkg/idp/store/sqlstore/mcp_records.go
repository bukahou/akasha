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

// MCPRecords MCP 入口的存储 (store.MCPRecords) 的 database/sql 实现, 表由 Dialect.Migrations(ComponentMCPAccess) 的
// 各步建出, 与 Records 的表互不相干。授权码、refresh 与同意记录的语句与 Records 是同一套。
//
// 访问令牌登记在与它一起签出的那一张 refresh 的行里 (access_ 开头的几列): 每次签发恰好一张 refresh、一张访问令牌, 所以
// 登记是同一条 INSERT; 作废一组 refresh 时, 那一组的行上的访问令牌一起写成 0。
type MCPRecords struct{ grants }

var _ store.MCPRecords = (*MCPRecords)(nil)

var mcpTables = grantTables{codes: "idp_mcp_auth_codes", refreshes: "idp_mcp_refresh_tokens", consents: "idp_mcp_consents", access: true}

// NewMCPRecords db 是应用打开的连接 (表已由应用的迁移建好)。
func NewMCPRecords(db *sql.DB, d Dialect) (*MCPRecords, error) {
	c, err := newConn(db, d)
	if err != nil {
		return nil, err
	}
	return &MCPRecords{grants{conn: c, t: mcpTables}}, nil
}

// ---- 访问令牌 ----

const accessColumns = `access_hash, access_scope, access_issued_at, access_expires_at`

func (r *MCPRecords) ExchangeCodeWithAccess(ctx context.Context, codeHash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	return r.exchange(ctx, codeHash, now, next, access)
}

func (r *MCPRecords) RotateRefreshWithAccess(ctx context.Context, oldHash string, now time.Time, next *op.RefreshToken, access *op.AccessToken) (bool, error) {
	return r.rotate(ctx, oldHash, now, next, access)
}

func (r *MCPRecords) FindAccessToken(ctx context.Context, tokenHash string) (*op.IssuedAccessToken, error) {
	return r.accessToken(ctx, "access_hash = ?", tokenHash)
}

func (r *MCPRecords) FindAccessTokenByRefresh(ctx context.Context, refreshHash string) (*op.AccessToken, error) {
	issued, err := r.accessToken(ctx, "access_hash IS NOT NULL AND token_hash = ?", refreshHash)
	if err != nil || issued == nil {
		return nil, err
	}
	return &issued.AccessToken, nil
}

func (r *MCPRecords) accessToken(ctx context.Context, where, hash string) (*op.IssuedAccessToken, error) {
	var (
		a               op.AccessToken
		issued, expires int64
	)
	rt, err := scanRefresh(r.db.QueryRowContext(ctx, r.d.bind(`SELECT `+refreshColumns+`, `+accessColumns+` FROM `+r.t.refreshes+` WHERE `+where), hash),
		&a.TokenHash, &a.Scope, &issued, &expires)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取访问令牌: %w", err)
	}
	if rt == nil {
		return nil, nil
	}
	a.IssuedAt, a.ExpiresAt = timeOf(issued), timeOf(expires)
	return &op.IssuedAccessToken{AccessToken: a, Refresh: *rt}, nil
}

// LastIssuedAt 只读索引 (user_id, client_id, resource, access_issued_at)。
func (r *MCPRecords) LastIssuedAt(ctx context.Context, userID account.UserID, resource string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	err := r.perClient(ctx, func(rows *sql.Rows) error {
		var (
			clientID string
			sec      int64
		)
		if err := rows.Scan(&clientID, &sec); err != nil {
			return err
		}
		out[clientID] = timeOf(sec)
		return nil
	}, `SELECT client_id, MAX(access_issued_at) FROM `+r.t.refreshes+` WHERE user_id = ? AND resource = ? AND access_issued_at IS NOT NULL GROUP BY client_id`, string(userID), resource)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取最近签发的时刻: %w", err)
	}
	return out, nil
}

// ---- 允许的记录 ----

func (r *MCPRecords) InsertNamed(ctx context.Context, rec *consent.Record, claimedName string) error {
	return r.insertConsent(ctx, rec, claimedName)
}

func (r *MCPRecords) ClaimedNames(ctx context.Context, userID account.UserID) (map[string]string, error) {
	out := map[string]string{}
	err := r.perClient(ctx, func(rows *sql.Rows) error {
		var clientID, name string
		if err := rows.Scan(&clientID, &name); err != nil {
			return err
		}
		out[clientID] = name // 按先后: 后面的覆盖前面的
		return nil
	}, `SELECT client_id, claimed_name FROM `+r.t.consents+` WHERE user_id = ? AND revoked_at IS NULL AND claimed_name <> '' ORDER BY created_at, id`, string(userID))
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取程序的名字: %w", err)
	}
	return out, nil
}

func (r *MCPRecords) perClient(ctx context.Context, scan func(*sql.Rows) error, query string, args ...any) error {
	rows, err := r.db.QueryContext(ctx, r.d.bind(query), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ---- 停车的请求 ----

func (r *MCPRecords) ParkRequest(ctx context.Context, p *store.ParkedRequest) error {
	if _, err := r.exec(ctx, `INSERT INTO idp_mcp_requests (handle_hash, request, expires_at) VALUES (?, ?, ?)`,
		p.HandleHash, p.Request, unixFloor(p.ExpiresAt)); err != nil {
		return fmt.Errorf("sqlstore: 存停车的请求: %w", err)
	}
	return nil
}

func (r *MCPRecords) FindParkedRequest(ctx context.Context, handleHash string) (*store.ParkedRequest, error) {
	p := store.ParkedRequest{HandleHash: handleHash}
	var expires int64
	err := r.db.QueryRowContext(ctx, r.d.bind(`SELECT request, expires_at FROM idp_mcp_requests WHERE handle_hash = ?`), handleHash).Scan(&p.Request, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取停车的请求: %w", err)
	}
	p.ExpiresAt = timeOf(expires)
	return &p, nil
}

// ---- 清理与注销 ----

// PurgeExpired 同 Records.PurgeExpired, 另把过期的停车请求一起删掉 (与授权码同一个截止时刻)。
func (r *MCPRecords) PurgeExpired(ctx context.Context, before op.PurgeCutoffs) (codes, refreshes int64, err error) {
	if _, err := r.deleteBatches(ctx, "idp_mcp_requests", "expires_at", "", unixCeil(before.CodesExpired)); err != nil {
		return 0, 0, fmt.Errorf("sqlstore: 清理停车的请求: %w", err)
	}
	return r.grants.PurgeExpired(ctx, before)
}

// ExpireUser 与 ExpireGrant 同一个事务, 只是按用户挑。
func (r *MCPRecords) ExpireUser(ctx context.Context, userID account.UserID, now time.Time) (int64, error) {
	return r.expireGrants(ctx, unixFloor(now), "user_id = ?", string(userID))
}

// EraseUser 授权码、refresh (连同访问令牌) 与允许的记录; 停车的请求还不知道是谁的, 自己会过期。
func (r *MCPRecords) EraseUser(ctx context.Context, userID account.UserID) error {
	return r.eraseUser(ctx, userID)
}
