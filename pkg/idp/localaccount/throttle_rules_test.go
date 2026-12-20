package localaccount_test

import (
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

func TestThrottleRules_Hold(t *testing.T) {
	r := localaccount.DefaultThrottleRules()
	if r.Threshold != 10 || r.SourceThreshold != 50 || r.Ceiling != 20 || r.DecayInterval != 5*time.Minute {
		t.Fatalf("默认规则 %+v", r)
	}
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	st := func(n int, last time.Time) localaccount.CounterState {
		return localaccount.CounterState{Count: n, FirstFailAt: last, LastFailAt: last}
	}
	acct, src := localaccount.CounterLoginAccount, localaccount.CounterLoginSource
	if h := r.Hold(acct, st(10, now), now); h.Spent || !h.LockedUntil.Equal(now.Add(5*time.Minute)) {
		t.Errorf("计数 10 (门槛): %+v, 期望锁到 5 分钟之后", h)
	}
	if h := r.Hold(acct, st(9, now), now); h.Spent || !h.LockedUntil.IsZero() {
		t.Errorf("计数 9: %+v, 期望没锁、没衰减完", h)
	}
	if h := r.Hold(acct, st(2, now.Add(-10*time.Minute)), now); !h.Spent {
		t.Errorf("计数 2、10 分钟前: %+v, 期望衰减完", h)
	}
	if h := r.Hold(src, st(10, now), now); !h.LockedUntil.IsZero() {
		t.Errorf("来源维计数 10: %+v, 来源维的门槛是 50", h)
	}
	if h := r.Hold(src, st(50, now), now); h.LockedUntil.IsZero() {
		t.Errorf("来源维计数 50: %+v, 期望锁着", h)
	}
	if h := r.Hold(localaccount.CounterSendAddress, st(100, now), now); h != (localaccount.CounterHold{}) {
		t.Errorf("发码的维不在退避规则里: %+v", h)
	}
	if h := (localaccount.ThrottleRules{}).Hold(acct, st(100, now), now); h != (localaccount.CounterHold{}) {
		t.Errorf("零值规则判不了: %+v", h)
	}
}

func TestDefaultThrottleRules_与默认策略下的门面一致(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Login = localaccount.LoginPolicy{} })
	if got, want := h.a.ThrottleRules(), localaccount.DefaultThrottleRules(); got != want {
		t.Errorf("门面 %+v, DefaultThrottleRules %+v", got, want)
	}
}
