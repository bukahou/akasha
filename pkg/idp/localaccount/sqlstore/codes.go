package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 码 (idp_local_codes): 主键 (用途, 主体), 一人一码 —— 重发是一条插入或更新, 换掉编号、哈希、次数与过期时刻,
// 旧码随之作废 (按旧编号的计次与消费都匹配不到)。编号是存储生成的随机串。

func (s *Store) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	id, expires := newID(), unixFloor(rec.ExpiresAt)
	if _, err := s.exec(ctx, s.d.q.issueCode,
		s.d.upsertArgs([]any{rec.Purpose, rec.Subject, id, hash, rec.Payload, expires}, id, hash, rec.Payload, expires)...); err != nil {
		return "", wrap("写码", err)
	}
	return id, nil
}

func (s *Store) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	rec := localaccount.CodeRecord{Purpose: purpose, Subject: subject}
	var (
		hash     []byte
		attempts int64
		expires  int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, code_hash, payload, attempts, expires_at FROM idp_local_codes
		WHERE purpose = ? AND subject = ? AND consumed_at IS NULL`, purpose, subject).
		Scan(&rec.ID, &hash, &rec.Payload, &attempts, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.CodeRecord{}, nil, false, nil
	}
	if err != nil {
		return localaccount.CodeRecord{}, nil, false, wrap("取码", err)
	}
	rec.Attempts, rec.ExpiresAt = int(attempts), timeOf(expires)
	return rec, hash, true, nil
}

// BumpCodeAttempts 加一与读回在同一个原子区间 (并发猜码时每一次拿到的都是自己那一次之后的值)。编号不存在时返回 0。
func (s *Store) BumpCodeAttempts(ctx context.Context, id string) (int, error) {
	var n int64
	wrote, err := s.writeThenRead(ctx, `UPDATE idp_local_codes SET attempts = attempts + 1 WHERE id = ?`, []any{id},
		"attempts", "FROM idp_local_codes WHERE id = ?", []any{id}, &n)
	if err != nil {
		return 0, wrap("给码计次", err)
	}
	if !wrote {
		return 0, nil
	}
	return int(n), nil
}

// ConsumeCode 一条带条件的 UPDATE (还没用过才标上), 看受影响行数: 并发拿同一个码只有一个得到 true。
func (s *Store) ConsumeCode(ctx context.Context, id string, at time.Time) (bool, error) {
	n, err := s.exec(ctx, `UPDATE idp_local_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`, unixFloor(at), id)
	if err != nil {
		return false, wrap("消费码", err)
	}
	return n > 0, nil
}

func (s *Store) DeleteCodesBySubject(ctx context.Context, subject string) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_codes WHERE subject = ?`, subject)
	if err != nil {
		return 0, wrap("删码", err)
	}
	return n, nil
}

func (s *Store) PurgeCodes(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.exec(ctx, `DELETE FROM idp_local_codes WHERE expires_at < ?`, unixCeil(before))
	if err != nil {
		return 0, wrap("清理码", err)
	}
	return n, nil
}
