package memstore

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Sessions 内存里的会话: 只适合测试 (进程重启全员掉线; 多副本下轮换只在一个副本里生效, 重放检测形同虚设)。
type Sessions struct {
	mu   sync.Mutex
	rows map[string]*sessionRow
	seq  int
	opts options
}

type sessionRow struct {
	rec localaccount.SessionRecord
	// hash 当前的 refresh 哈希; prev 上一个; family 家族密钥的哈希 (更早用过的令牌靠它认出归属, 否则只能拒绝而不能反击;
	// 从 gokit 搬过来的会话为空)
	hash, prev, family []byte
	valid              bool
}

var _ localaccount.SessionStore = (*Sessions)(nil)

// NewSessions 构造。
func NewSessions(opts ...Option) *Sessions {
	return &Sessions{rows: map[string]*sessionRow{}, opts: build(opts)}
}

func cloneRecord(r localaccount.SessionRecord) localaccount.SessionRecord {
	r.Methods = slices.Clone(r.Methods)
	return r
}

func (s *Sessions) usable(r *sessionRow) bool { return r.valid && s.opts.now().Before(r.rec.ExpiresAt) }

func (s *Sessions) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.makeRoom(ctx)
	s.seq++
	rec.ID = "s" + strconv.Itoa(s.seq)
	rec.CreatedAt, rec.LastActiveAt, rec.ExpiresAt = sec(rec.CreatedAt), sec(rec.LastActiveAt), sec(rec.ExpiresAt)
	rec.RotatedAt, rec.AuthenticatedAt = sec(rec.RotatedAt), sec(rec.AuthenticatedAt)
	s.rows[rec.ID] = &sessionRow{rec: cloneRecord(rec), hash: slices.Clone(refresh.Token), family: slices.Clone(refresh.Family), valid: true}
	return cloneRecord(rec), nil
}

func (s *Sessions) FindSessionByHash(_ context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if s.usable(r) && bytes.Equal(r.hash, hash) {
			return cloneRecord(r.rec), true, nil
		}
	}
	return localaccount.SessionRecord{}, false, nil
}

// makeRoom 满了时腾出一个位置: 先清已过期的; 还满就挤已吊销的里最早过期的, 没有吊销的再挤最早过期的。
func (s *Sessions) makeRoom(ctx context.Context) {
	if len(s.rows) < s.opts.maxEntries {
		return
	}
	now := s.opts.now()
	evicted := 0
	for id, r := range s.rows {
		if !now.Before(r.rec.ExpiresAt) {
			delete(s.rows, id)
			evicted++
		}
	}
	if len(s.rows) >= s.opts.maxEntries {
		var victim *sessionRow
		for _, r := range s.rows {
			switch {
			case victim == nil, victim.valid && !r.valid:
				victim = r
			case victim.valid == r.valid && (r.rec.ExpiresAt.Before(victim.rec.ExpiresAt) ||
				r.rec.ExpiresAt.Equal(victim.rec.ExpiresAt) && r.rec.ID < victim.rec.ID):
				victim = r
			}
		}
		delete(s.rows, victim.rec.ID)
		evicted++
	}
	s.opts.reportEvicted(ctx, evicted, "sessions", "")
}

// replaceHash 换成新的一张: 旧的挪进「上一个」, 家族记成新的那一张的。
func (r *sessionRow) replaceHash(next localaccount.RefreshHashes) {
	r.prev, r.hash, r.family = r.hash, slices.Clone(next.Token), slices.Clone(next.Family)
}

// RotateSession 整个操作在锁里完成, 相当于单条原子语句: 并发拿同一个旧哈希只有一方匹配得上。
func (s *Sessions) RotateSession(_ context.Context, old, next localaccount.RefreshHashes, newExpiry, at time.Time, device localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.find(func(r *sessionRow) bool { return s.usable(r) && bytes.Equal(r.hash, old.Token) }); r != nil {
		r.replaceHash(next)
		r.rec.ExpiresAt, r.rec.LastActiveAt, r.rec.RotatedAt = sec(newExpiry), sec(at), sec(at)
		r.rec.Device = device
		return cloneRecord(r.rec), localaccount.RotateRotated, nil
	}
	for _, kind := range []struct {
		match   func(r *sessionRow) bool
		outcome localaccount.RotateOutcome
	}{
		{func(r *sessionRow) bool { return len(r.prev) > 0 && bytes.Equal(r.prev, old.Token) }, localaccount.RotateJustReplaced},
		{func(r *sessionRow) bool { return len(old.Family) > 0 && bytes.Equal(r.family, old.Family) }, localaccount.RotateReplayed},
		{func(r *sessionRow) bool { return bytes.Equal(r.hash, old.Token) }, localaccount.RotateRevoked},
	} {
		r := s.find(kind.match)
		if r == nil {
			continue
		}
		rec := localaccount.SessionRecord{ID: r.rec.ID, UserID: r.rec.UserID, RotatedAt: r.rec.RotatedAt}
		if !s.usable(r) {
			return rec, localaccount.RotateRevoked, nil
		}
		return rec, kind.outcome, nil
	}
	return localaccount.SessionRecord{}, localaccount.RotateUnknown, nil
}

func (s *Sessions) find(match func(r *sessionRow) bool) *sessionRow {
	for _, r := range s.rows {
		if match(r) {
			return r
		}
	}
	return nil
}

func (s *Sessions) ReissueSession(_ context.Context, sessionID string, prevHash []byte, next localaccount.RefreshHashes, newExpiry, at time.Time) (localaccount.SessionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[sessionID]
	if !ok || !s.usable(r) || !bytes.Equal(r.prev, prevHash) {
		return localaccount.SessionRecord{}, false, nil
	}
	r.hash, r.family = slices.Clone(next.Token), slices.Clone(next.Family)
	r.rec.ExpiresAt, r.rec.LastActiveAt, r.rec.RotatedAt = sec(newExpiry), sec(at), sec(at)
	return cloneRecord(r.rec), true, nil
}

func (s *Sessions) ElevateSession(_ context.Context, userID account.UserID, oldHash []byte, next localaccount.RefreshHashes, methods []localaccount.MethodKind, level localaccount.AssuranceLevel, at time.Time) (localaccount.SessionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.find(func(r *sessionRow) bool { return s.usable(r) && r.rec.UserID == userID && bytes.Equal(r.hash, oldHash) })
	if r == nil {
		return localaccount.SessionRecord{}, false, nil
	}
	r.replaceHash(next)
	r.rec.Methods, r.rec.Level, r.rec.AuthenticatedAt = slices.Clone(methods), level, sec(at)
	r.rec.LastActiveAt, r.rec.RotatedAt = sec(at), sec(at)
	return cloneRecord(r.rec), true, nil
}

func (s *Sessions) RevokeSessionByHash(_ context.Context, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if bytes.Equal(r.hash, hash) {
			r.valid = false
		}
	}
	return nil
}

func (s *Sessions) RevokeSession(_ context.Context, userID account.UserID, sessionID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.rows[sessionID]; ok && r.rec.UserID == userID && s.usable(r) {
		r.valid = false
		return true, nil
	}
	return false, nil
}

func (s *Sessions) RevokeUserSessions(_ context.Context, userID account.UserID) (int, error) {
	return s.revokeWhere(func(r *sessionRow) bool { return r.rec.UserID == userID }), nil
}

func (s *Sessions) DeleteUserSessions(_ context.Context, userID account.UserID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.rows {
		if r.rec.UserID == userID {
			delete(s.rows, id)
			n++
		}
	}
	return n, nil
}

func (s *Sessions) RevokeOtherSessions(_ context.Context, userID account.UserID, keep string) (int, error) {
	return s.revokeWhere(func(r *sessionRow) bool { return r.rec.UserID == userID && r.rec.ID != keep }), nil
}

func (s *Sessions) RevokeSessionsCreatedBefore(_ context.Context, before time.Time) (int, error) {
	return s.revokeWhere(func(r *sessionRow) bool { return r.rec.CreatedAt.Before(before) }), nil
}

func (s *Sessions) revokeWhere(match func(*sessionRow) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.rows {
		if r.valid && match(r) {
			r.valid = false
			n++
		}
	}
	return n
}

func (s *Sessions) ListUserSessions(_ context.Context, userID account.UserID) ([]localaccount.SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []localaccount.SessionRecord
	for _, r := range s.rows {
		if s.usable(r) && r.rec.UserID == userID {
			out = append(out, cloneRecord(r.rec))
		}
	}
	slices.SortFunc(out, func(a, b localaccount.SessionRecord) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (s *Sessions) PurgeSessions(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for id, r := range s.rows {
		if r.rec.ExpiresAt.Before(before) {
			delete(s.rows, id)
			n++
		}
	}
	return n, nil
}
