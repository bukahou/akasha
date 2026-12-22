package redisstore

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 会话: 键的布局与脚本见 sessions_lua.go。轮换、再发、提升、吊销都是一个脚本 (条件判断与改写在 Redis 里一次做完):
// 并发拿同一个旧哈希只有一方匹配得上。

func (s *Store) sessionBase() string { return s.prefix + kindSession }

func optUnix(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return strconv.FormatInt(t.Unix(), 10)
}

func encodeMethods(m []localaccount.MethodKind) string {
	parts := make([]string, len(m))
	for i, k := range m {
		parts[i] = string(k)
	}
	return strings.Join(parts, ",")
}

// errBadRecord 记录的字段认不出 (被别的程序改过)。
var errBadRecord = errors.New("会话记录的格式不对")

// parseSession HGETALL 的结果 → 记录。
func parseSession(id string, flat []any) (localaccount.SessionRecord, error) {
	f := map[string]string{}
	for i := 0; i+1 < len(flat); i += 2 {
		k, _ := flat[i].(string)
		v, _ := flat[i+1].(string)
		f[k] = v
	}
	num := func(k string) (int64, error) { return strconv.ParseInt(f[k], 10, 64) }
	opt := func(k string) (time.Time, error) {
		if f[k] == "" {
			return time.Time{}, nil
		}
		n, err := num(k)
		return timeOf(n), err
	}
	c, e1 := num("c")
	la, e2 := num("la")
	e, e3 := num("e")
	lv, e4 := num("lv")
	ra, e5 := opt("ra")
	aa, e6 := opt("aa")
	if err := errors.Join(e1, e2, e3, e4, e5, e6); err != nil || f["u"] == "" {
		return localaccount.SessionRecord{}, errBadRecord
	}
	rec := localaccount.SessionRecord{
		ID: id, UserID: account.UserID(f["u"]), CreatedAt: timeOf(c), LastActiveAt: timeOf(la), ExpiresAt: timeOf(e), RotatedAt: ra,
		Device: localaccount.Device{Description: f["dd"], Source: f["ds"]}, Level: localaccount.AssuranceLevel(lv), AuthenticatedAt: aa,
	}
	if f["m"] != "" {
		for _, m := range strings.Split(f["m"], ",") {
			rec.Methods = append(rec.Methods, localaccount.MethodKind(m))
		}
	}
	return rec, nil
}

// scriptRecord 脚本返回的 {1, 编号, HGETALL}。
func scriptRecord(res []any) (localaccount.SessionRecord, error) {
	id, _ := res[1].(string)
	flat, _ := res[2].([]any)
	return parseSession(id, flat)
}

func code(res []any) int64 {
	if len(res) == 0 {
		return -1
	}
	n, _ := res[0].(int64)
	return n
}

func (s *Store) keepUntil(exp time.Time) int64 { return exp.Add(sessionRetention).Unix() }

func (s *Store) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	rec.ID = newID()
	now := s.now()
	err := createSessionScript.Run(ctx, s.c, []string{s.sessionBase()}, rec.ID, string(rec.UserID), hex.EncodeToString(refresh.Token), hex.EncodeToString(refresh.Family),
		rec.CreatedAt.Unix(), rec.LastActiveAt.Unix(), rec.ExpiresAt.Unix(), optUnix(rec.RotatedAt), rec.Device.Description, rec.Device.Source,
		encodeMethods(rec.Methods), int64(rec.Level), optUnix(rec.AuthenticatedAt), s.keepUntil(rec.ExpiresAt), now.Add(-sessionRetention).Unix()).Err()
	if err != nil {
		return localaccount.SessionRecord{}, wrap("建会话", err)
	}
	for _, t := range []*time.Time{&rec.CreatedAt, &rec.LastActiveAt, &rec.ExpiresAt, &rec.RotatedAt, &rec.AuthenticatedAt} {
		if !t.IsZero() {
			*t = timeOf(t.Unix())
		}
	}
	rec.Methods = slices.Clone(rec.Methods)
	return rec, nil
}

func (s *Store) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	h := hex.EncodeToString(hash)
	id, err := s.c.Get(ctx, s.sessionBase()+"h:"+h).Result()
	if errors.Is(err, redis.Nil) {
		return localaccount.SessionRecord{}, false, nil
	}
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("取会话", err)
	}
	return s.loadValid(ctx, id, h)
}

// loadValid 读一条会话, 只认有效的 (wantHash 非空时还要求当前哈希是它)。
func (s *Store) loadValid(ctx context.Context, id, wantHash string) (localaccount.SessionRecord, bool, error) {
	m, err := s.c.HGetAll(ctx, s.sessionBase()+"r:"+id).Result()
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("取会话", err)
	}
	if len(m) == 0 || m["rv"] != "0" || (wantHash != "" && m["h"] != wantHash) {
		return localaccount.SessionRecord{}, false, nil
	}
	flat := make([]any, 0, 2*len(m))
	for k, v := range m {
		flat = append(flat, k, v)
	}
	rec, err := parseSession(id, flat)
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap("取会话", err)
	}
	if !s.now().Before(rec.ExpiresAt) {
		return localaccount.SessionRecord{}, false, nil
	}
	return rec, true, nil
}

func (s *Store) RotateSession(ctx context.Context, old, next localaccount.RefreshHashes, newExpiry, at time.Time, device localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	res, err := rotateSessionScript.Run(ctx, s.c, []string{s.sessionBase()}, hex.EncodeToString(old.Token), hex.EncodeToString(old.Family),
		hex.EncodeToString(next.Token), hex.EncodeToString(next.Family), newExpiry.Unix(), at.Unix(), device.Description, device.Source, s.now().Unix(), s.keepUntil(newExpiry)).Slice()
	if err != nil {
		return localaccount.SessionRecord{}, localaccount.RotateUnknown, wrap("轮换会话", err)
	}
	switch code(res) {
	case 1:
		rec, err := scriptRecord(res)
		if err != nil {
			return localaccount.SessionRecord{}, localaccount.RotateUnknown, wrap("轮换会话", err)
		}
		return rec, localaccount.RotateRotated, nil
	case 2:
		return missedRecord(res), localaccount.RotateJustReplaced, nil
	case 3:
		return missedRecord(res), localaccount.RotateRevoked, nil
	case 4:
		return missedRecord(res), localaccount.RotateReplayed, nil
	}
	return localaccount.SessionRecord{}, localaccount.RotateUnknown, nil
}

// missedRecord 没换到时脚本返回的 {结果, 编号, 用户, 轮换时刻 (可能没有)}。
func missedRecord(res []any) localaccount.SessionRecord {
	id, _ := res[1].(string)
	user, _ := res[2].(string)
	rec := localaccount.SessionRecord{ID: id, UserID: account.UserID(user)}
	if len(res) > 3 {
		rotated, _ := res[3].(string)
		if n, err := strconv.ParseInt(rotated, 10, 64); err == nil {
			rec.RotatedAt = timeOf(n)
		}
	}
	return rec
}

func (s *Store) ReissueSession(ctx context.Context, sessionID string, prevHash []byte, next localaccount.RefreshHashes, newExpiry, at time.Time) (localaccount.SessionRecord, bool, error) {
	res, err := reissueSessionScript.Run(ctx, s.c, []string{s.sessionBase()}, sessionID, hex.EncodeToString(prevHash), hex.EncodeToString(next.Token),
		hex.EncodeToString(next.Family), newExpiry.Unix(), at.Unix(), s.now().Unix(), s.keepUntil(newExpiry)).Slice()
	return s.updated(res, err, "再发会话")
}

func (s *Store) ElevateSession(ctx context.Context, userID account.UserID, oldHash []byte, next localaccount.RefreshHashes, methods []localaccount.MethodKind, level localaccount.AssuranceLevel, at time.Time) (localaccount.SessionRecord, bool, error) {
	res, err := elevateSessionScript.Run(ctx, s.c, []string{s.sessionBase()}, string(userID), hex.EncodeToString(oldHash), hex.EncodeToString(next.Token),
		hex.EncodeToString(next.Family), encodeMethods(methods), int64(level), at.Unix(), s.now().Unix()).Slice()
	return s.updated(res, err, "提升会话")
}

func (s *Store) updated(res []any, err error, what string) (localaccount.SessionRecord, bool, error) {
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap(what, err)
	}
	if code(res) != 1 {
		return localaccount.SessionRecord{}, false, nil
	}
	rec, err := scriptRecord(res)
	if err != nil {
		return localaccount.SessionRecord{}, false, wrap(what, err)
	}
	return rec, true, nil
}

func (s *Store) RevokeSessionByHash(ctx context.Context, hash []byte) error {
	if err := revokeByHashScript.Run(ctx, s.c, []string{s.sessionBase()}, hex.EncodeToString(hash)).Err(); err != nil {
		return wrap("吊销会话", err)
	}
	return nil
}

func (s *Store) RevokeSession(ctx context.Context, userID account.UserID, sessionID string) (bool, error) {
	n, err := revokeOneScript.Run(ctx, s.c, []string{s.sessionBase()}, string(userID), sessionID, s.now().Unix()).Int()
	if err != nil {
		return false, wrap("吊销会话", err)
	}
	return n == 1, nil
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID account.UserID) (int, error) {
	return s.revokeUser(ctx, userID, "")
}

func (s *Store) RevokeOtherSessions(ctx context.Context, userID account.UserID, keepSessionID string) (int, error) {
	return s.revokeUser(ctx, userID, keepSessionID)
}

func (s *Store) revokeUser(ctx context.Context, userID account.UserID, keep string) (int, error) {
	n, err := revokeUserScript.Run(ctx, s.c, []string{s.sessionBase()}, string(userID), keep).Int()
	if err != nil {
		return 0, wrap("吊销会话", err)
	}
	return n, nil
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID account.UserID) (int, error) {
	n, err := deleteUserSessionsScript.Run(ctx, s.c, []string{s.sessionBase()}, string(userID)).Int()
	if err != nil {
		return 0, wrap("删会话", err)
	}
	return n, nil
}

func (s *Store) ListUserSessions(ctx context.Context, userID account.UserID) ([]localaccount.SessionRecord, error) {
	ids, err := s.c.SMembers(ctx, s.sessionBase()+"u:"+string(userID)).Result()
	if err != nil {
		return nil, wrap("列出会话", err)
	}
	var out []localaccount.SessionRecord
	for _, id := range ids {
		rec, ok, err := s.loadValid(ctx, id, "")
		if err != nil {
			return nil, err
		}
		if ok && rec.UserID == userID {
			out = append(out, rec)
		}
	}
	slices.SortFunc(out, func(a, b localaccount.SessionRecord) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// scriptBatch 清理、吊销全部时, 一个脚本最多处理几条会话: 脚本跑着的时候整个 Redis 不响应别的请求。
const scriptBatch = 500

// PurgeSessions 一批一批地删, 中途出错时返回已删的条数与错误; 重跑接着删。
func (s *Store) PurgeSessions(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for {
		res, err := purgeSessionsScript.Run(ctx, s.c, []string{s.sessionBase()}, unixCeil(before), scriptBatch).Int64Slice()
		if err != nil {
			return total, wrap("清理会话", err)
		}
		total += res[1]
		if res[0] < scriptBatch {
			return total, nil
		}
	}
}

// RevokeSessionsCreatedBefore 用 ZSCAN 走一遍全部会话的编号 (从头到尾一直在的都走得到; 之后才建的走不走到都不影响),
// 每个脚本最多处理 scriptBatch 条。中途出错时返回已吊销的条数与错误; 重跑接着做。
func (s *Store) RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error) {
	total := 0
	var cursor uint64
	for {
		pairs, next, err := s.c.ZScan(ctx, s.sessionBase()+"x", cursor, "", scriptBatch).Result()
		if err != nil {
			return total, wrap("吊销全部会话", err)
		}
		ids := make([]any, 0, len(pairs)/2)
		for i := 0; i < len(pairs); i += 2 { // 编号与分数交替
			ids = append(ids, pairs[i])
		}
		for batch := range slices.Chunk(ids, scriptBatch) {
			n, err := revokeCreatedBeforeScript.Run(ctx, s.c, []string{s.sessionBase()}, append([]any{unixCeil(before)}, batch...)...).Int()
			if err != nil {
				return total, wrap("吊销全部会话", err)
			}
			total += n
		}
		if cursor = next; cursor == 0 {
			return total, nil
		}
	}
}
