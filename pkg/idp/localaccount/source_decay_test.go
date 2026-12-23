package localaccount_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 失败次数真的随时间减少: 衰减写在存储里, 不是只在读的时候算。只在读的时候算的话, 每一次新的失败都把起点推到此刻,
// 之前过去的时间白过了 —— 零星的输错会一直往上加。

// 60 个人共用一个出口, 每小时有一个人输错一次: 一周里口令正确的登录一次都不被限, 凭找回码设口令也不被限。
func TestSignIn_零星输错不会把共用出口锁住(t *testing.T) {
	const people, mail = 60, "last@example.com"
	h := newHarness(t)
	for i := range people {
		h.user(fmt.Sprintf("user%d", i), "", strongPassword)
	}
	limited := 0
	for hour := range 24 * 7 {
		if _, err := h.signIn(fmt.Sprintf("user%d", hour%people), "not the password"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
			t.Fatalf("第 %d 小时输错的那一次: %v", hour, err)
		}
		for q := range 5 {
			h.clk.advance(10 * time.Minute)
			if _, err := h.signIn(fmt.Sprintf("user%d", (hour+30+q)%people), strongPassword); err != nil {
				limited++
			}
		}
		h.clk.advance(10 * time.Minute)
	}
	if limited != 0 {
		t.Errorf("口令正确的登录有 %d 次没登进去", limited)
	}
	h.user("last", mail, strongPassword)
	if _, err := h.recover(mail, h.startRecovery(mail), "another good passphrase"); err != nil {
		t.Errorf("同一个出口凭找回码设口令: %v", err)
	}
}

// 4 天里零星错了 25 次 (默认门槛 50 的一半): 早就减完了, 登录不要求人机验证。
func TestSignIn_零星输错之后不要求人机验证(t *testing.T) {
	asked := 0
	h := newHarness(t, func(c *localaccount.Config) {
		c.Challenge = challengeFunc(func(context.Context, localaccount.ChallengeRequest) error { asked++; return nil })
	})
	for i := range 26 {
		h.user(fmt.Sprintf("user%d", i), "", strongPassword)
	}
	for i := range 25 {
		_, _ = h.signIn(fmt.Sprintf("user%d", i), "not the password")
		h.clk.advance(4 * time.Hour)
	}
	if _, err := h.signIn("user25", strongPassword); err != nil || asked != 0 {
		t.Errorf("要了 %d 次人机验证 (%v), 期望 0 次: 「过半」没有按此刻还剩的次数算", asked, err)
	}
}

// stalePeeks 计数存储: burst 为 true 时读到的都是零 —— 同时到达的一大批, 都在别人计上之前读过。
type stalePeeks struct {
	localaccount.CounterStore
	burst bool
}

func (s *stalePeeks) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	if s.burst {
		return localaccount.CounterState{}, nil
	}
	return s.CounterStore.PeekCounter(ctx, dim, key)
}

// 一次几千次的突发: 最长锁到说好的时长 (MaxLockout), 之后零星的输错不会把它重新锁上。
func TestSignIn_突发之后按说好的时长恢复(t *testing.T) {
	for name, mode := range map[string]localaccount.SourceDimensionMode{"来源维度": localaccount.SourceDimensionOn, "账号维度": localaccount.SourceDimensionOff} {
		t.Run(name, func(t *testing.T) {
			store := &stalePeeks{}
			h := newHarness(t, func(c *localaccount.Config) {
				c.Policy.Login.SourceDimension = mode
				store.CounterStore, c.LoginCounters = c.LoginCounters, store
			})
			h.user("alice", "alice@example.com", strongPassword)
			store.burst = true
			for range 3000 {
				_, _ = h.signIn("alice", "not the password")
			}
			store.burst = false
			if _, err := h.signIn("alice", strongPassword); localaccount.CodeOf(err) != localaccount.CodeThrottled {
				t.Fatalf("突发当时应被限, 得到 %v", err)
			}
			h.clk.advance(h.a.ThrottleRules().MaxLockout)
			for i := range 3 {
				if _, err := h.signIn("alice", "not the password"); (i == 0) != (localaccount.CodeOf(err) == localaccount.CodeInvalidCredentials) {
					t.Fatalf("过了最长的锁定时长之后第 %d 次输错: %v; 期望第一次得到评估 (之前还剩门槛 − 1 次), 之后被限", i+1, err)
				}
			}
			// 再过一个间隔就又能登录: 不会因为突发时计上过几千次而重新锁很久
			h.clk.advance(h.a.ThrottleRules().DecayInterval)
			if _, err := h.signIn("alice", strongPassword); err != nil {
				t.Errorf("又过了一个衰减间隔: %v", err)
			}
		})
	}
}

// challengeFunc 一个函数当 ChallengeVerifier。
type challengeFunc func(context.Context, localaccount.ChallengeRequest) error

func (f challengeFunc) VerifyChallenge(ctx context.Context, req localaccount.ChallengeRequest) error {
	return f(ctx, req)
}
