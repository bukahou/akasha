package localaccounttest

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// reuseGrace 重用宽限的用例里的宽限期。
const reuseGrace = 30 * time.Second

// anyUser 谁都在、都能用的用户表。
type anyUser struct{ localaccount.UserReader }

func (anyUser) GetLocalUser(_ context.Context, id account.UserID) (*account.User, error) {
	return &account.User{ID: id, Enabled: true}, nil
}

// reuseAccounts 架在 s 上、开着重用宽限的门面。
func reuseAccounts(s localaccount.SessionStore, clock *Clock) (*localaccount.Accounts, error) {
	return localaccount.NewAccounts(localaccount.Config{
		Users: anyUser{}, Sessions: s, Clock: clock.Now, SessionsCheckedPerRequest: true,
		Keys:   localaccount.KeyRing{RefreshTokens: localaccount.KeySet{Current: bytes.Repeat([]byte{5}, 32)}},
		Policy: localaccount.Policy{Sessions: localaccount.SessionPolicy{RefreshReuseGrace: reuseGrace}},
		IssueAccess: func(_ context.Context, info localaccount.SessionInfo, at time.Time) (string, time.Time, error) {
			return "access-" + info.SessionID, at.Add(time.Minute), nil
		},
	})
}

// sessionReuseCases 续期的重用宽限 (门面与存储合起来): 同时续期的几方拿到同一张、之后都不掉线; 过了宽限期照旧是重放。
func sessionReuseCases(uid func(string) account.UserID) []sessionCase {
	u1 := uid("u1")
	start := func(ctx context.Context, a *localaccount.Accounts, clock *Clock) (string, error) {
		tok, err := a.Sessions.Start(ctx, localaccount.SessionStart{Auth: localaccount.Authentication{UserID: u1, At: clock.Now(),
			Methods: []localaccount.MethodKind{localaccount.MethodPassword}, Level: localaccount.AssuranceAAL1}})
		if err != nil {
			return "", err
		}
		return tok.RefreshToken, nil
	}
	refresh := func(ctx context.Context, a *localaccount.Accounts, token string) (string, error) {
		tok, err := a.Sessions.Refresh(ctx, localaccount.SessionRefresh{RefreshToken: token})
		if err != nil {
			return "", err
		}
		return tok.RefreshToken, nil
	}
	return []sessionCase{
		{"重用宽限: 几个请求同时拿同一张续期, 拿到的是同一张, 之后谁续都行", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			a, err := reuseAccounts(s, clock)
			if err != nil {
				return err
			}
			other, err := start(ctx, a, clock)
			if err != nil {
				return err
			}
			token, err := start(ctx, a, clock)
			if err != nil {
				return err
			}
			for round := range 4 {
				var mu sync.Mutex
				got := map[string]int{}
				if err := parallel(8, func(int) error {
					next, err := refresh(ctx, a, token)
					mu.Lock()
					defer mu.Unlock()
					got[next]++
					return err
				}); err != nil {
					return failf("第 %d 轮: 同时续期的有一方被拒: %w", round, err)
				}
				if len(got) != 1 {
					return failf("第 %d 轮: 同时续期的拿到了 %d 张不同的 refresh: 只有一张算数, 别的再来就是重放", round, len(got))
				}
				for next := range got {
					token = next
				}
				clock.Advance(5 * time.Minute)
			}
			if list, err := s.ListUserSessions(ctx, u1); err != nil || len(list) != 2 {
				return failf("应仍是 2 条有效会话, 得到 %d (%v)", len(list), err)
			}
			if _, err := refresh(ctx, a, other); err != nil {
				return failf("另一条会话掉线了: %w", err)
			}
			return nil
		}},
		{"重用宽限: 只给刚换掉的那一张、只在宽限期内; 认出重放就吊销全部", func(ctx context.Context, s localaccount.SessionStore, clock *Clock) error {
			for name, c := range map[string]struct {
				before func(a *localaccount.Accounts, next string) error
				replay bool
			}{
				"宽限期内":     {func(*localaccount.Accounts, string) error { clock.Advance(reuseGrace / 2); return nil }, false},
				"过了宽限期":    {func(*localaccount.Accounts, string) error { clock.Advance(reuseGrace); return nil }, true},
				"下一张已经被用过": {func(a *localaccount.Accounts, next string) error { _, err := refresh(ctx, a, next); return err }, true},
			} {
				a, err := reuseAccounts(s, clock)
				if err != nil {
					return err
				}
				token, err := start(ctx, a, clock)
				if err != nil {
					return err
				}
				next, err := refresh(ctx, a, token)
				if err != nil {
					return err
				}
				if err := c.before(a, next); err != nil {
					return err
				}
				again, err := refresh(ctx, a, token)
				if (err != nil) != c.replay || !c.replay && again != next {
					return failf("%s: 得到 %v, 同一张 = %v", name, err, again == next)
				}
				list, err := s.ListUserSessions(ctx, u1)
				if err != nil || (len(list) == 0) != c.replay {
					return failf("%s: 之后有 %d 条有效会话 (%v), 期望判成重放 = %v", name, len(list), err, c.replay)
				}
				if _, err := s.RevokeUserSessions(ctx, u1); err != nil {
					return err
				}
			}
			return nil
		}},
	}
}
