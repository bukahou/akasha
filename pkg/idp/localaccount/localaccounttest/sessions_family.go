package localaccounttest

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// sessionFamilyCases 按家族认令牌: 一条会话用过的任何一张都认得出归属; 会话已失效时哪一张都只是「已登出」。
func sessionFamilyCases(uid func(string) account.UserID) []sessionCase {
	u1, u2 := uid("u1"), uid("u2")
	create, found := createSession, sessionFound
	device := localaccount.Device{}

	rotate := func(ctx context.Context, s localaccount.SessionStore, old, next string, at time.Time) error {
		if _, out, err := s.RotateSession(ctx, refreshOf(old), refreshOf(next), at.Add(time.Hour), at, device); err != nil || out != localaccount.RotateRotated {
			return failf("%s → %s: %v (%v)", old, next, out, err)
		}
		return nil
	}
	// expect 拿 tok 来换, 应得到 want, 带着 (不是查无来历时) 会话编号与用户, 而且什么都没换出来
	expect := func(ctx context.Context, s localaccount.SessionStore, tok string, want localaccount.RotateOutcome, id string, user account.UserID) error {
		got, out, err := s.RotateSession(ctx, refreshOf(tok), refreshOf("x/1"), Base.Add(time.Hour), Base, device)
		if err != nil || out != want {
			return failf("拿 %s 来换应为 %v, 得到 %v (%v)", tok, want, out, err)
		}
		if want != localaccount.RotateUnknown && (got.ID != id || got.UserID != user) {
			return failf("拿 %s 来换 (%v) 应带出会话 %q 与用户 %q, 得到 %+v", tok, want, id, user, got)
		}
		if found(ctx, s, "x/1") {
			return failf("拿 %s 来换 (%v) 换出了新令牌", tok, want)
		}
		return nil
	}

	return []sessionCase{
		{"家族: 续过几次之后, 用过的每一张都认得出; 只有刚换掉的是 JustReplaced, 更早的都是 Replayed", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "t/1")
			if err != nil {
				return err
			}
			if _, err := create(ctx, s, u2, "other/1"); err != nil {
				return err
			}
			for i, step := range [][2]string{{"t/1", "t/2"}, {"t/2", "t/3"}, {"t/3", "t/4"}} {
				if err := rotate(ctx, s, step[0], step[1], Base.Add(time.Duration(i+1)*time.Minute)); err != nil {
					return err
				}
			}
			for tok, want := range map[string]localaccount.RotateOutcome{
				"t/1": localaccount.RotateReplayed, "t/2": localaccount.RotateReplayed, "t/3": localaccount.RotateJustReplaced,
				"t/never-issued": localaccount.RotateReplayed, "nobody/1": localaccount.RotateUnknown,
			} {
				if err := expect(ctx, s, tok, want, c.ID, u1); err != nil {
					return err
				}
			}
			if got, _, err := s.RotateSession(ctx, refreshOf("t/3"), refreshOf("x/1"), Base.Add(time.Hour), Base, device); err != nil || !sameSecond(got.RotatedAt, Base.Add(3*time.Minute)) {
				return failf("刚换掉的那一张要带出轮换时刻 (宽限期按它算): %+v (%v)", got, err)
			}
			if !found(ctx, s, "t/4") || !found(ctx, s, "other/1") {
				return failf("认重放动了当前的那一张, 或别人的会话")
			}
			return nil
		}},
		{"会话吊销或过期之后, 当前的、刚换掉的、更早的都是 Revoked: 一张旧令牌不会反复触发重放", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			for name, end := range map[string]func(id string) error{
				"r": func(id string) error { _, err := s.RevokeSession(ctx, u1, id); return err },
				"h": func(string) error { return s.RevokeSessionByHash(ctx, refreshHash("h/3")) },
				"a": func(string) error { _, err := s.RevokeUserSessions(ctx, u1); return err },
				"e": func(string) error { clock.Advance(24 * time.Hour); return nil },
			} {
				rec := sessionRec(u1)
				rec.ExpiresAt = clock.Now().Add(time.Hour)
				c, err := s.CreateSession(ctx, rec, refreshOf(name+"/1"))
				if err != nil {
					return err
				}
				if err := rotate(ctx, s, name+"/1", name+"/2", clock.Now()); err != nil {
					return err
				}
				if err := rotate(ctx, s, name+"/2", name+"/3", clock.Now()); err != nil {
					return err
				}
				if err := end(c.ID); err != nil {
					return err
				}
				for range 2 {
					for _, tok := range []string{name + "/1", name + "/2", name + "/3"} {
						if err := expect(ctx, s, tok, localaccount.RotateRevoked, c.ID, u1); err != nil {
							return failf("%w (失效的办法 %s; 判成重放的话, 本人重新登录之后的会话每次都被踢掉)", err, name)
						}
					}
				}
			}
			return nil
		}},
		{"没有家族的旧令牌: 几条并存不相撞, 按上一个与当前哈希认, 续一次就有了家族", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			a, err := create(ctx, s, u1, "legacy-a")
			if err != nil {
				return err
			}
			if _, err := create(ctx, s, u2, "legacy-b"); err != nil {
				return failf("第二条没有家族的会话建不了 (空的家族不能算同一个): %v", err)
			}
			if err := expect(ctx, s, "legacy-unknown", localaccount.RotateUnknown, "", ""); err != nil {
				return failf("%w (没有家族的令牌不能按「家族为空」找到别人的会话)", err)
			}
			if err := rotate(ctx, s, "legacy-a", "n/1", Base); err != nil {
				return err
			}
			if err := expect(ctx, s, "legacy-a", localaccount.RotateJustReplaced, a.ID, u1); err != nil {
				return err
			}
			if err := expect(ctx, s, "n/0", localaccount.RotateReplayed, a.ID, u1); err != nil {
				return failf("%w (换成新格式的那一次就要把家族记下来)", err)
			}
			if err := rotate(ctx, s, "n/1", "n/2", Base); err != nil {
				return err
			}
			if err := rotate(ctx, s, "n/2", "n/3", Base); err != nil {
				return err
			}
			if err := expect(ctx, s, "n/1", localaccount.RotateReplayed, a.ID, u1); err != nil {
				return err
			}
			if !found(ctx, s, "legacy-b") {
				return failf("别的旧会话受了影响")
			}
			return nil
		}},
		{"ElevateSession 把旧的挪进上一个: 提升之前就被偷的令牌再来仍认得出", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "t/1")
			if err != nil {
				return err
			}
			if err := rotate(ctx, s, "t/1", "t/2", Base); err != nil {
				return err
			}
			at := Base.Add(7 * time.Minute)
			if _, ok, err := s.ElevateSession(ctx, u1, refreshHash("t/2"), refreshOf("t/3"), []localaccount.MethodKind{localaccount.MethodPassword}, localaccount.AssuranceAAL1, at); err != nil || !ok {
				return failf("提升: (%v, %v)", ok, err)
			}
			got, out, err := s.RotateSession(ctx, refreshOf("t/2"), refreshOf("x/1"), Base.Add(time.Hour), at, device)
			if err != nil || out != localaccount.RotateJustReplaced || got.UserID != u1 || !sameSecond(got.RotatedAt, at) {
				return failf("提升时换掉的那一张应为 JustReplaced、轮换时刻是提升的时刻: %+v %v (%v)", got, out, err)
			}
			if err := expect(ctx, s, "t/1", localaccount.RotateReplayed, c.ID, u1); err != nil {
				return err
			}
			// 没有家族的旧会话: 提升也换成新格式
			legacy, err := create(ctx, s, u1, "legacy")
			if err != nil {
				return err
			}
			if _, ok, err := s.ElevateSession(ctx, u1, refreshHash("legacy"), refreshOf("n/1"), nil, localaccount.AssuranceAAL1, at); err != nil || !ok {
				return failf("提升旧会话: (%v, %v)", ok, err)
			}
			if err := expect(ctx, s, "legacy", localaccount.RotateJustReplaced, legacy.ID, u1); err != nil {
				return err
			}
			return expect(ctx, s, "n/0", localaccount.RotateReplayed, legacy.ID, u1)
		}},
		{"ReissueSession 换下来的当前那一张不留: 再来是 Replayed; 宽限的那一张仍是 JustReplaced", func(ctx context.Context, s localaccount.SessionStore, _ *Clock) error {
			c, err := create(ctx, s, u1, "legacy")
			if err != nil {
				return err
			}
			if err := rotate(ctx, s, "legacy", "a/1", Base); err != nil {
				return err
			}
			// 旧令牌没有家族, 再发时起的是另一个家族
			for _, next := range []string{"b/1", "b/2"} {
				if _, ok, err := s.ReissueSession(ctx, c.ID, refreshHash("legacy"), refreshOf(next), Base.Add(time.Hour), Base); err != nil || !ok {
					return failf("再发成 %s: (%v, %v)", next, ok, err)
				}
			}
			if !found(ctx, s, "b/2") || found(ctx, s, "b/1") {
				return failf("再发之后当前的应是最后一次发的那一张")
			}
			if err := expect(ctx, s, "b/1", localaccount.RotateReplayed, c.ID, u1); err != nil {
				return err
			}
			return expect(ctx, s, "legacy", localaccount.RotateJustReplaced, c.ID, u1)
		}},
	}
}
