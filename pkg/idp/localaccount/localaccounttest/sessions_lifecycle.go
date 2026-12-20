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
	}
}
