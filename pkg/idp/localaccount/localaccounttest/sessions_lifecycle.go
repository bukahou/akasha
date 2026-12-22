package localaccounttest

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// sessionLifecycleCases 会话到期与注销: 过期的会话不再续, 注销时连行一起删。
func sessionLifecycleCases(uid func(string) account.UserID) []sessionCase {
	u1, u2 := uid("u1"), uid("u2")
	create, found := createSession, sessionFound
	return []sessionCase{
		{"过期 (没吊销) 的会话不轮换、不再发、不提升: Rotate 为 Revoked", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			c, err := create(ctx, s, u1, "t1")
			if err != nil {
				return err
			}
			if _, _, err := s.RotateSession(ctx, refreshOf("t1"), refreshOf("t2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil {
				return err
			}
			clock.Advance(time.Hour + time.Second)
			got, out, err := s.RotateSession(ctx, refreshOf("t2"), refreshOf("t3"), Base.Add(3*time.Hour), clock.Now(), localaccount.Device{})
			if err != nil || out != localaccount.RotateRevoked || got.UserID != u1 {
				return failf("过期的会话再续期应为 Revoked 并带 UserID, 得到 %+v %v %v (换成 Rotated 等于让过期的 refresh 复活)", got, out, err)
			}
			if found(ctx, s, "t3") {
				return failf("过期的会话被换出了新的 refresh")
			}
			if _, ok, err := s.ReissueSession(ctx, c.ID, refreshHash("t1"), refreshOf("t4"), Base.Add(3*time.Hour), clock.Now()); err != nil || ok {
				return failf("过期的会话不能再发 (%v, %v)", ok, err)
			}
			if _, ok, err := s.ElevateSession(ctx, u1, refreshHash("t2"), refreshOf("t5"), nil, localaccount.AssuranceAAL1, clock.Now()); err != nil || ok {
				return failf("过期的会话不能提升 (%v, %v)", ok, err)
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
			if _, _, err := s.RotateSession(ctx, refreshOf("b"), refreshOf("b2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil {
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
			if _, out, err := s.RotateSession(ctx, refreshOf("b"), refreshOf("x"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil || out != localaccount.RotateUnknown {
				return failf("删了之后上一个哈希也该查无来历 (行不在了), 得到 %v (%v)", out, err)
			}
			if _, out, _ := s.RotateSession(ctx, refreshOf("a"), refreshOf("y"), Base.Add(time.Hour), Base, localaccount.Device{}); out != localaccount.RotateUnknown {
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
		{"RevokeSessionsCreatedBefore 吊销所有人建立得早于界限的, 之后建的不动, 幂等", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			if _, err := create(ctx, s, u1, "a/1"); err != nil {
				return err
			}
			if _, err := create(ctx, s, u2, "b/1"); err != nil {
				return err
			}
			gone, err := create(ctx, s, u2, "gone/1")
			if err != nil {
				return err
			}
			if _, err := s.RevokeSession(ctx, u2, gone.ID); err != nil {
				return err
			}
			cut := Base.Add(5 * time.Second)
			later := sessionRec(u1)
			later.CreatedAt = cut // 恰好在界限上: 不算早于
			if _, err := s.CreateSession(ctx, later, refreshOf("later/1")); err != nil {
				return err
			}
			// 续期不改建立时刻: 之前建的会话续过了也算
			if _, _, err := s.RotateSession(ctx, refreshOf("a/1"), refreshOf("a/2"), Base.Add(time.Hour), cut.Add(time.Minute), localaccount.Device{}); err != nil {
				return err
			}
			if n, err := s.RevokeSessionsCreatedBefore(ctx, cut); err != nil || n != 2 {
				return failf("应吊销 2 条 (已吊销的不算), 得到 (%d, %v)", n, err)
			}
			if found(ctx, s, "a/2") || found(ctx, s, "b/1") || !found(ctx, s, "later/1") {
				return failf("吊销错了: 之前建的 a=%v b=%v, 之后建的 %v", found(ctx, s, "a/2"), found(ctx, s, "b/1"), found(ctx, s, "later/1"))
			}
			if _, out, err := s.RotateSession(ctx, refreshOf("b/1"), refreshOf("b/2"), Base.Add(time.Hour), Base, localaccount.Device{}); err != nil || out != localaccount.RotateRevoked {
				return failf("被登出的会话再来应为 Revoked, 得到 %v (%v)", out, err)
			}
			if n, err := s.RevokeSessionsCreatedBefore(ctx, cut); err != nil || n != 0 {
				return failf("再来一次应为 (0, nil), 得到 (%d, %v)", n, err)
			}
			return nil
		}},
	}
}
