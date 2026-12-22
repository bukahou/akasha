package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 会话 (idp_local_sessions)。轮换、再发、提升都是一条带条件的 UPDATE (「有效」= 没吊销且没过期, 条件里带此刻),
// 写与读回在同一个原子区间: 并发拿同一个旧哈希只有一方匹配得上, 一条会话不会分裂成两条。
//
// ⚠️ SET 里 prev_hash = refresh_hash 必须写在 refresh_hash = ? 之前: MySQL 的单表 UPDATE 从左到右赋值,
// 后面的表达式看到的是前面已经改过的值 (反过来写, 上一个哈希就成了新哈希, 重放再也认不出来)。
//
// 三列哈希: refresh_hash 当前的 (唯一)、prev_hash 上一个、family_hash 家族的 (唯一; 从 gokit 搬过来、还没续过期的会话为
// NULL, 唯一索引里几个 NULL 互不相撞)。
//
// 会话的读与写要走同一个主库: 读走从库时, 刚轮换过的会话在从库上还是旧的, 续期会被判成存储前后不一致而拒绝。

// 设备信息的列宽 (字节); 超长的截掉 (来自客户端, 只给人看)。
const (
	maxDeviceDescriptionBytes = 1024
	maxDeviceSourceBytes      = 255
)

const sessionCols = `id, user_id, created_at, last_active_at, expires_at, rotated_at, device_description, device_source,
	methods, assurance_level, authenticated_at`

type sessionRow struct {
	rec                  localaccount.SessionRecord
	userID, methods      string
	created, active, exp int64
	rotated, authed      sql.NullInt64
	level                int64
}

func (r *sessionRow) dest() []any {
	return []any{&r.rec.ID, &r.userID, &r.created, &r.active, &r.exp, &r.rotated, &r.rec.Device.Description,
		&r.rec.Device.Source, &r.methods, &r.level, &r.authed}
}

func (r *sessionRow) record() localaccount.SessionRecord {
	rec := r.rec
	rec.UserID, rec.CreatedAt, rec.LastActiveAt, rec.ExpiresAt = account.UserID(r.userID), timeOf(r.created), timeOf(r.active), timeOf(r.exp)
	rec.RotatedAt, rec.AuthenticatedAt, rec.Level = timeOrZero(r.rotated), timeOrZero(r.authed), localaccount.AssuranceLevel(r.level)
	rec.Methods = decodeMethods(r.methods)
	return rec
}

func encodeMethods(m []localaccount.MethodKind) string {
	parts := make([]string, len(m))
	for i, k := range m {
		parts[i] = string(k)
	}
	return strings.Join(parts, ",")
}

func decodeMethods(s string) []localaccount.MethodKind {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]localaccount.MethodKind, len(parts))
	for i, p := range parts {
		out[i] = localaccount.MethodKind(p)
	}
	return out
}

func (s *Store) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	rec.ID = newID()
	rec.Device = localaccount.Device{Description: clip(rec.Device.Description, maxDeviceDescriptionBytes), Source: clip(rec.Device.Source, maxDeviceSourceBytes)}
	if _, err := s.exec(ctx, `INSERT INTO idp_local_sessions (id, user_id, refresh_hash, prev_hash, family_hash, created_at, last_active_at, expires_at,
		rotated_at, device_description, device_source, methods, assurance_level, authenticated_at, revoked)
		VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		rec.ID, string(rec.UserID), refresh.Token, nullableHash(refresh.Family), unixFloor(rec.CreatedAt), unixFloor(rec.LastActiveAt), unixFloor(rec.ExpiresAt),
		nullableUnix(rec.RotatedAt), rec.Device.Description, rec.Device.Source, encodeMethods(rec.Methods), int64(rec.Level),
		nullableUnix(rec.AuthenticatedAt)); err != nil {
		return localaccount.SessionRecord{}, wrap("建会话", err)
	}
	row := sessionRow{rec: rec, userID: string(rec.UserID), methods: encodeMethods(rec.Methods), level: int64(rec.Level),
		created: unixFloor(rec.CreatedAt), active: unixFloor(rec.LastActiveAt), exp: unixFloor(rec.ExpiresAt),
		rotated: nullableUnix(rec.RotatedAt), authed: nullableUnix(rec.AuthenticatedAt)}
	return row.record(), nil
}

func (s *Store) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	var row sessionRow
	err := s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM idp_local_sessions
		WHERE refresh_hash = ? AND revoked = 0 AND expires_at > ?`, hash, unixFloor(s.now())).Scan(row.dest()...)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.SessionRecord{}, false, nil
	}
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("取会话", err)
	}
	return row.record(), true, nil
}

func (s *Store) RotateSession(ctx context.Context, old, next localaccount.RefreshHashes, newExpiry, at time.Time, device localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	var row sessionRow
	wrote, err := s.writeThenRead(ctx, `UPDATE idp_local_sessions SET prev_hash = refresh_hash, refresh_hash = ?, family_hash = ?, expires_at = ?,
		last_active_at = ?, rotated_at = ?, device_description = ?, device_source = ?
		WHERE refresh_hash = ? AND revoked = 0 AND expires_at > ?`,
		[]any{next.Token, nullableHash(next.Family), unixFloor(newExpiry), unixFloor(at), unixFloor(at), clip(device.Description, maxDeviceDescriptionBytes),
			clip(device.Source, maxDeviceSourceBytes), old.Token, unixFloor(s.now())},
		sessionCols, "FROM idp_local_sessions WHERE refresh_hash = ?", []any{next.Token}, row.dest()...)
	if err != nil {
		return localaccount.SessionRecord{}, localaccount.RotateUnknown, wrap("轮换会话", err)
	}
	if wrote {
		return row.record(), localaccount.RotateRotated, nil
	}
	return s.classifyMiss(ctx, old)
}

// classifyMiss 轮换没换到时是哪一种: 依次按上一个哈希 (刚换掉的那一张)、家族 (更早用过的)、当前哈希找这张令牌属于哪条会话,
// 都没有 = 查无来历。找到的会话已失效 (吊销、过期) 时一律是「已登出」; 当前哈希对得上却没换到, 只能是已失效。
func (s *Store) classifyMiss(ctx context.Context, old localaccount.RefreshHashes) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	for _, by := range []struct {
		column  string
		hash    []byte
		outcome localaccount.RotateOutcome
	}{
		{"prev_hash", old.Token, localaccount.RotateJustReplaced},
		{"family_hash", old.Family, localaccount.RotateReplayed},
		{"refresh_hash", old.Token, localaccount.RotateRevoked},
	} {
		if len(by.hash) == 0 {
			continue
		}
		var (
			id, userID       string
			rotated          sql.NullInt64
			revoked, expires int64
		)
		err := s.db.QueryRowContext(ctx, `SELECT id, user_id, rotated_at, revoked, expires_at FROM idp_local_sessions WHERE `+by.column+` = ? LIMIT 1`, by.hash).
			Scan(&id, &userID, &rotated, &revoked, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return localaccount.SessionRecord{}, localaccount.RotateUnknown, wrap("轮换会话", err)
		}
		rec := localaccount.SessionRecord{ID: id, UserID: account.UserID(userID), RotatedAt: timeOrZero(rotated)}
		if revoked != 0 || expires <= unixFloor(s.now()) {
			return rec, localaccount.RotateRevoked, nil
		}
		return rec, by.outcome, nil
	}
	return localaccount.SessionRecord{}, localaccount.RotateUnknown, nil
}

func (s *Store) ReissueSession(ctx context.Context, sessionID string, prevHash []byte, next localaccount.RefreshHashes, newExpiry, at time.Time) (localaccount.SessionRecord, bool, error) {
	var row sessionRow
	wrote, err := s.writeThenRead(ctx, `UPDATE idp_local_sessions SET refresh_hash = ?, family_hash = ?, expires_at = ?, last_active_at = ?, rotated_at = ?
		WHERE id = ? AND prev_hash = ? AND revoked = 0 AND expires_at > ?`,
		[]any{next.Token, nullableHash(next.Family), unixFloor(newExpiry), unixFloor(at), unixFloor(at), sessionID, prevHash, unixFloor(s.now())},
		sessionCols, "FROM idp_local_sessions WHERE id = ?", []any{sessionID}, row.dest()...)
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("再发会话", err)
	}
	if !wrote {
		return localaccount.SessionRecord{}, false, nil
	}
	return row.record(), true, nil
}

func (s *Store) ElevateSession(ctx context.Context, userID account.UserID, oldHash []byte, next localaccount.RefreshHashes, methods []localaccount.MethodKind, level localaccount.AssuranceLevel, at time.Time) (localaccount.SessionRecord, bool, error) {
	var row sessionRow
	wrote, err := s.writeThenRead(ctx, `UPDATE idp_local_sessions SET prev_hash = refresh_hash, refresh_hash = ?, family_hash = ?, methods = ?,
		assurance_level = ?, authenticated_at = ?, last_active_at = ?, rotated_at = ?
		WHERE user_id = ? AND refresh_hash = ? AND revoked = 0 AND expires_at > ?`,
		[]any{next.Token, nullableHash(next.Family), encodeMethods(methods), int64(level), unixFloor(at), unixFloor(at), unixFloor(at), string(userID), oldHash, unixFloor(s.now())},
		sessionCols, "FROM idp_local_sessions WHERE refresh_hash = ?", []any{next.Token}, row.dest()...)
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("提升会话", err)
	}
	if !wrote {
		return localaccount.SessionRecord{}, false, nil
	}
	return row.record(), true, nil
}

func (s *Store) RevokeSessionByHash(ctx context.Context, hash []byte) error {
	if _, err := s.exec(ctx, `UPDATE idp_local_sessions SET revoked = 1 WHERE refresh_hash = ? AND revoked = 0`, hash); err != nil {
		return wrap("吊销会话", err)
	}
	return nil
}

func (s *Store) RevokeSession(ctx context.Context, userID account.UserID, sessionID string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE idp_local_sessions SET revoked = 1 WHERE id = ? AND user_id = ? AND revoked = 0 AND expires_at > ?`,
		sessionID, string(userID), unixFloor(s.now()))
	if err != nil {
		return false, wrap("吊销会话", err)
	}
	return n > 0, nil
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID account.UserID) (int, error) {
	n, err := s.exec(ctx, `UPDATE idp_local_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0`, string(userID))
	if err != nil {
		return 0, wrap("吊销会话", err)
	}
	return int(n), nil
}

func (s *Store) RevokeOtherSessions(ctx context.Context, userID account.UserID, keepSessionID string) (int, error) {
	n, err := s.exec(ctx, `UPDATE idp_local_sessions SET revoked = 1 WHERE user_id = ? AND id <> ? AND revoked = 0`,
		string(userID), keepSessionID)
	if err != nil {
		return 0, wrap("吊销会话", err)
	}
	return int(n), nil
}

// RevokeSessionsCreatedBefore 沿主键一段一段走 (每段 batchRows 行, 各自提交), 段里建立得早于 before 的标成吊销。
// 按「还没吊销的前几行」取批的话, 后面的每一批都要把前面已经吊销的再扫一遍。
func (s *Store) RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error) {
	total, after := 0, ""
	for {
		where, args := "id > ?", []any{after}
		var last string // 这一段的最后一行; 不满一段时没有, 一直做到表尾
		err := s.db.QueryRowContext(ctx, `SELECT id FROM idp_local_sessions WHERE id > ? ORDER BY id LIMIT 1 OFFSET ?`, after, batchRows-1).Scan(&last)
		tail := errors.Is(err, sql.ErrNoRows)
		switch {
		case err != nil && !tail:
			return total, wrap("吊销全部会话", err)
		case !tail:
			where, args = "id > ? AND id <= ?", []any{after, last}
		}
		n, err := s.execReadCommitted(ctx, `UPDATE idp_local_sessions SET revoked = 1 WHERE `+where+` AND revoked = 0 AND created_at < ?`,
			append(args, unixCeil(before))...)
		total += int(n)
		if err != nil {
			return total, wrap("吊销全部会话", err)
		}
		if tail {
			return total, nil
		}
		after = last
	}
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID account.UserID) (int, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_sessions WHERE user_id = ?`, string(userID))
	if err != nil {
		return 0, wrap("删会话", err)
	}
	return int(n), nil
}

func (s *Store) ListUserSessions(ctx context.Context, userID account.UserID) ([]localaccount.SessionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionCols+` FROM idp_local_sessions
		WHERE user_id = ? AND revoked = 0 AND expires_at > ? ORDER BY created_at, id`, string(userID), unixFloor(s.now()))
	if err != nil {
		return nil, wrap("列出会话", err)
	}
	defer rows.Close()
	var out []localaccount.SessionRecord
	for rows.Next() {
		var row sessionRow
		if err := rows.Scan(row.dest()...); err != nil {
			return nil, wrap("列出会话", err)
		}
		out = append(out, row.record())
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("列出会话", err)
	}
	return out, nil
}

func (s *Store) PurgeSessions(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.deleteBefore(ctx, "idp_local_sessions", "expires_at", before)
	if err != nil {
		return n, wrap("清理会话", err)
	}
	return n, nil
}
