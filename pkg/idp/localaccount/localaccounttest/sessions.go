package localaccounttest

import (
	"context"
	"crypto/sha256"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// SessionOptions 会话契约里随应用而变的部分。
type SessionOptions struct {
	// UserID 把用例里的逻辑名 ("u1"、"u2"、"other") 映射成存储接受的编号 (UUID、整数……)。
	// 不设则原样使用。映射必须是单射。
	UserID func(name string) account.UserID
}

// RunSessionStore 会话存储的契约。factory 拿到的时钟要交给实现 (过期按它算)。
func RunSessionStore(t *testing.T, factory func(t *testing.T, clock *Clock) localaccount.SessionStore, opts ...SessionOptions) {
	t.Helper()
	uid := func(name string) account.UserID { return account.UserID(name) }
	if len(opts) > 0 && opts[0].UserID != nil {
		uid = opts[0].UserID
	}
	run(t, sessionCases(uid), factory)
}

func refreshHash(s string) []byte { sum := sha256.Sum256([]byte("refresh:" + s)); return sum[:] }

func sessionRec(user account.UserID) localaccount.SessionRecord {
	return localaccount.SessionRecord{
		UserID: user, CreatedAt: Base, LastActiveAt: Base, ExpiresAt: Base.Add(time.Hour),
		Device:  localaccount.Device{Description: "localaccounttest", Source: "203.0.113.1"},
		Methods: []localaccount.MethodKind{localaccount.MethodPassword}, Level: localaccount.AssuranceAAL1, AuthenticatedAt: Base,
	}
}

type sessionCase = storeCase[localaccount.SessionStore]

func sessionCases(uid func(string) account.UserID) []sessionCase {
	u1, u2, other := uid("u1"), uid("u2"), uid("other")
	create := func(ctx context.Context, s localaccount.SessionStore, user account.UserID, tok string) (localaccount.SessionRecord, error) {
		return s.CreateSession(ctx, sessionRec(user), refreshHash(tok))
	}
	found := func(ctx context.Context, s localaccount.SessionStore, tok string) bool {
		_, ok, err := s.FindSessionByHash(ctx, refreshHash(tok))
		return ok && err == nil
	}
	return []sessionCase{
		{"Create 返回带编号的记录, 编号互不相同, 字段原样存取", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			a, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			b, err := create(ctx, s, u1, "t2")
			if err != nil {
				return err
			}
			if a.ID == "" || a.ID == b.ID || a.UserID != u1 {
				return failf("编号必须非空且唯一、UserID 原样: %q %q %q", a.ID, b.ID, a.UserID)
			}
			got, ok, err := s.FindSessionByHash(ctx, refreshHash("t1"))
			if err != nil || !ok || got.ID != a.ID || got.Device != sessionRec(u1).Device ||
				!slices.Equal(got.Methods, []localaccount.MethodKind{localaccount.MethodPassword}) || got.Level != localaccount.AssuranceAAL1 ||
				!sameSecond(got.CreatedAt, Base) || !sameSecond(got.AuthenticatedAt, Base) {
				return failf("取回的记录与写入的不同: %+v (%v, %v)", got, ok, err)
			}
			return nil
		}},
		{"FindByHash 只命中有效会话 (吊销、过期的不算)", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			if _, err := create(ctx, s, u1, "t1"); err != nil {
				return err
			}
			if !found(ctx, s, "t1") || found(ctx, s, "nope") {
				return failf("应只命中刚建的")
			}
			if err := s.RevokeSessionByHash(ctx, refreshHash("t1")); err != nil {
				return err
			}
			if found(ctx, s, "t1") {
				return failf("吊销之后还命中")
			}
			if _, err := create(ctx, s, u1, "t2"); err != nil {
				return err
			}
			clock.Advance(time.Hour + time.Second)
			if found(ctx, s, "t2") {
				return failf("过期之后还命中")
			}
			return nil
		}},
		{"Rotate 成功: 旧哈希失效、新哈希生效, 更新过期、轮换时刻与设备, 建立时刻不变", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			at, exp := Base.Add(time.Minute), Base.Add(2*time.Hour)
			dev := localaccount.Device{Description: "new-device", Source: "203.0.113.2"}
			got, out, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t2"), exp, at, dev)
			if err != nil || out != localaccount.RotateRotated || got.ID != c.ID || got.UserID != u1 {
				return failf("应 Rotated 并返回这条会话: %+v %v %v", got, out, err)
			}
			if !sameSecond(got.ExpiresAt, exp) || !sameSecond(got.RotatedAt, at) || got.Device != dev || !sameSecond(got.CreatedAt, Base) {
				return failf("轮换后的字段不对: %+v (建立时刻不能变: 改口令之前建立的会话按它失效)", got)
			}
			if found(ctx, s, "t1") || !found(ctx, s, "t2") {
				return failf("轮换后旧哈希还在或新哈希不在")
			}
			return nil
		}},
		{"Rotate 用上一个哈希 = 重放, 带出 UserID 与上一次轮换的时刻", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "t1"); err != nil {
				return err
			}
			at := Base.Add(time.Minute)
			if _, _, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t2"), Base.Add(time.Hour), at, localaccount.Device{}); err != nil {
				return err
			}
			got, out, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t3"), Base.Add(time.Hour), at.Add(time.Second), localaccount.Device{})
			if err != nil || out != localaccount.RotateReplayed {
				return failf("拿已被换走的令牌再换应为 Replayed, 得到 %v (%v): 分不清重放与已登出, 处置会反过来", out, err)
			}
			if got.UserID != u1 || got.ID == "" || !sameSecond(got.RotatedAt, at) {
				return failf("重放时必须带出归属与上一次轮换的时刻 (空 UserID 等于放弃反击): %+v", got)
			}
			if found(ctx, s, "t3") || !found(ctx, s, "t2") {
				return failf("重放不得换出新会话, 也不该动当前的")
			}
			return nil
		}},
		{"Rotate 命中当前哈希但已吊销 = 已登出, 不是重放", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "t1"); err != nil {
				return err
			}
			if err := s.RevokeSessionByHash(ctx, refreshHash("t1")); err != nil {
				return err
			}
			got, out, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t2"), Base.Add(time.Hour), Base, localaccount.Device{})
			if err != nil || out != localaccount.RotateRevoked || got.UserID != u1 {
				return failf("已登出的会话再续期应为 Revoked 并带 UserID, 得到 %+v %v %v (判成重放会把该用户全部会话吊掉)", got, out, err)
			}
			return nil
		}},
		{"过期 (没吊销) 的会话不轮换、不再发、不提升: Rotate 为 Revoked", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			c, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			if _, _, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil {
				return err
			}
			clock.Advance(time.Hour + time.Second)
			got, out, err := s.RotateSession(ctx, refreshHash("t2"), refreshHash("t3"), Base.Add(3*time.Hour), clock.Now(), localaccount.Device{})
			if err != nil || out != localaccount.RotateRevoked || got.UserID != u1 {
				return failf("过期的会话再续期应为 Revoked 并带 UserID, 得到 %+v %v %v (换成 Rotated 等于让过期的 refresh 复活)", got, out, err)
			}
			if found(ctx, s, "t3") {
				return failf("过期的会话被换出了新的 refresh")
			}
			if _, ok, err := s.ReissueSession(ctx, c.ID, refreshHash("t1"), refreshHash("t4"), Base.Add(3*time.Hour), clock.Now()); err != nil || ok {
				return failf("过期的会话不能再发 (%v, %v)", ok, err)
			}
			if _, ok, err := s.ElevateSession(ctx, u1, refreshHash("t2"), refreshHash("t5"), nil, localaccount.AssuranceAAL1, clock.Now()); err != nil || ok {
				return failf("过期的会话不能提升 (%v, %v)", ok, err)
			}
			return nil
		}},
		{"Rotate 未知哈希 = Unknown 且无错", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, out, err := s.RotateSession(ctx, refreshHash("ghost"), refreshHash("x"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil || out != localaccount.RotateUnknown {
				return failf("得到 %v %v", out, err)
			}
			return nil
		}},
		{"并发 Rotate 同一个旧哈希只成功一次", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "t1"); err != nil {
				return err
			}
			wins := make(chan struct{}, 32)
			if err := parallel(32, func(i int) error {
				_, out, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("new"+strconv.Itoa(i)), Base.Add(time.Hour), Base, localaccount.Device{})
				if out == localaccount.RotateRotated {
					wins <- struct{}{}
				}
				return err
			}); err != nil {
				return err
			}
			if len(wins) != 1 {
				return failf("并发 32 次轮换同一个旧哈希成功了 %d 次: 一条会话分裂成了多条", len(wins))
			}
			return nil
		}},
		{"ReissueSession 只在上一个哈希对得上、会话有效时生效", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			if _, _, err := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil {
				return err
			}
			if _, ok, err := s.ReissueSession(ctx, c.ID, refreshHash("wrong"), refreshHash("t3"), Base.Add(time.Hour), Base); err != nil || ok {
				return failf("上一个哈希对不上也再发了 (%v, %v)", ok, err)
			}
			got, ok, err := s.ReissueSession(ctx, c.ID, refreshHash("t1"), refreshHash("t3"), Base.Add(2*time.Hour), Base.Add(time.Second))
			if err != nil || !ok || got.ID != c.ID {
				return failf("宽限期的再发应生效: %+v (%v, %v)", got, ok, err)
			}
			if found(ctx, s, "t2") || !found(ctx, s, "t3") {
				return failf("再发之后当前哈希应换成新的")
			}
			// 上一个哈希不动: 宽限期内再来一次仍认得是重放 (由门面按时刻判宽限)
			if _, out, _ := s.RotateSession(ctx, refreshHash("t1"), refreshHash("t4"), Base.Add(time.Hour), Base, localaccount.Device{}); out != localaccount.RotateReplayed {
				return failf("再发之后上一个哈希应仍认得, 得到 %v", out)
			}
			if _, err := s.RevokeSession(ctx, u1, c.ID); err != nil {
				return err
			}
			if _, ok, _ := s.ReissueSession(ctx, c.ID, refreshHash("t1"), refreshHash("t5"), Base.Add(time.Hour), Base); ok {
				return failf("已吊销的会话不能再发")
			}
			return nil
		}},
		{"ElevateSession 更新认证信息并换新的 refresh, 只认本人与当前哈希", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "t1"); err != nil {
				return err
			}
			methods := []localaccount.MethodKind{localaccount.MethodPassword, localaccount.MethodEmailCode}
			if _, ok, err := s.ElevateSession(ctx, other, refreshHash("t1"), refreshHash("t2"), methods, localaccount.AssuranceAAL1, Base); err != nil || ok {
				return failf("别人的编号提升了我的会话 (%v, %v)", ok, err)
			}
			at := Base.Add(5 * time.Minute)
			got, ok, err := s.ElevateSession(ctx, u1, refreshHash("t1"), refreshHash("t2"), methods, localaccount.AssuranceAAL1, at)
			if err != nil || !ok || !slices.Equal(got.Methods, methods) || !sameSecond(got.AuthenticatedAt, at) {
				return failf("提升后的记录不对: %+v (%v, %v)", got, ok, err)
			}
			if found(ctx, s, "t1") || !found(ctx, s, "t2") {
				return failf("提升之后应换成新的 refresh")
			}
			return nil
		}},
		{"按编号吊销必须同时匹配用户 (防越权)", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			if revoked, err := s.RevokeSession(ctx, other, c.ID); err != nil || revoked {
				return failf("别人的编号应为 (false, nil), 得到 (%v, %v)", revoked, err)
			}
			if !found(ctx, s, "t1") {
				return failf("别人的编号吊销了我的会话")
			}
			if revoked, err := s.RevokeSession(ctx, u1, c.ID); err != nil || !revoked {
				return failf("本人吊销应为 (true, nil), 得到 (%v, %v)", revoked, err)
			}
			if found(ctx, s, "t1") {
				return failf("本人吊销之后应失效")
			}
			if revoked, err := s.RevokeSession(ctx, u1, c.ID); err != nil || revoked {
				return failf("已失效的再吊销应为 (false, nil), 得到 (%v, %v)", revoked, err)
			}
			return nil
		}},
		{"吊销全部、吊销其它、列出", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			keep, err := create(ctx, s, u1, "k")
			if err != nil {
				return err
			}
			for _, tok := range []string{"o1", "o2"} {
				if _, err := create(ctx, s, u1, tok); err != nil {
					return err
				}
			}
			if _, err := create(ctx, s, u2, "other"); err != nil {
				return err
			}
			if list, err := s.ListUserSessions(ctx, u1); err != nil || len(list) != 3 {
				return failf("u1 应有 3 条, 得到 %d (%v)", len(list), err)
			}
			if n, err := s.RevokeOtherSessions(ctx, u1, keep.ID); err != nil || n != 2 {
				return failf("吊销其它应 2 条, 得到 (%d, %v)", n, err)
			}
			if !found(ctx, s, "k") {
				return failf("吊销其它把保留的那条也吊了")
			}
			if n, err := s.RevokeUserSessions(ctx, u1); err != nil || n != 1 {
				return failf("吊销全部应 1 条, 得到 (%d, %v)", n, err)
			}
			if list, _ := s.ListUserSessions(ctx, u1); len(list) != 0 {
				return failf("吊销全部之后还剩 %d 条", len(list))
			}
			if !found(ctx, s, "other") {
				return failf("吊销 u1 波及了 u2")
			}
			return nil
		}},
		{"DeleteUserSessions 删掉这个用户的全部行 (含已吊销的, 之后连重放也认不出), 不碰别人, 幂等", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "a"); err != nil {
				return err
			}
			if _, err := create(ctx, s, u1, "b"); err != nil {
				return err
			}
			if _, _, err := s.RotateSession(ctx, refreshHash("b"), refreshHash("b2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil {
				return err
			}
			if err := s.RevokeSessionByHash(ctx, refreshHash("a")); err != nil {
				return err
			}
			if _, err := create(ctx, s, u2, "keep"); err != nil {
				return err
			}
			if n, err := s.DeleteUserSessions(ctx, u1); err != nil || n != 2 {
				return failf("应删 2 行 (含已吊销的), 得到 (%d, %v)", n, err)
			}
			if _, out, err := s.RotateSession(ctx, refreshHash("b"), refreshHash("x"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil || out != localaccount.RotateUnknown {
				return failf("删了之后上一个哈希也该查无来历 (行不在了), 得到 %v (%v)", out, err)
			}
			if _, out, _ := s.RotateSession(ctx, refreshHash("a"), refreshHash("y"), Base.Add(time.Hour), Base, localaccount.Device{}); out != localaccount.RotateUnknown {
				return failf("已吊销的那一行也该删掉, 得到 %v", out)
			}
			if !found(ctx, s, "keep") {
				return failf("删 u1 波及了 u2")
			}
			if n, err := s.DeleteUserSessions(ctx, u1); err != nil || n != 0 {
				return failf("再删应为 (0, nil), 得到 (%d, %v)", n, err)
			}
			return nil
		}},
		{"Purge 删掉过期的, 幂等", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			old := sessionRec(u1)
			old.ExpiresAt = Base.Add(-time.Hour)
			if _, err := s.CreateSession(ctx, old, refreshHash("old")); err != nil {
				return err
			}
			if _, err := create(ctx, s, u1, "new"); err != nil {
				return err
			}
			if n, err := s.PurgeSessions(ctx, Base); err != nil || n != 1 {
				return failf("应删 1 条, 得到 (%d, %v)", n, err)
			}
			if n, err := s.PurgeSessions(ctx, Base); err != nil || n != 0 {
				return failf("再删应为 0, 得到 (%d, %v)", n, err)
			}
			if !found(ctx, s, "new") {
				return failf("没过期的被删了")
			}
			return nil
		}},
	}
}
