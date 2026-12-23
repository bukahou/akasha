package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// stepUp 开一条近期认证 (手里的凭证太旧了), 返回句柄。
func (h *harness) stepUp(id account.UserID) string {
	h.t.Helper()
	stale := h.proof(id)
	stale.At = stale.At.Add(-time.Hour)
	step, err := h.a.StepUp.Begin(context.Background(), localaccount.StepUpRequest{Current: stale})
	if err != nil || step.State != localaccount.StepNeedFactor {
		h.t.Fatalf("%+v, %v", step, err)
	}
	return step.Flow
}

// 登录着的本人再交口令 (改口令、近期认证) 的两条路。
func (h *harness) reverifyWays(id account.UserID) map[string]func(held localaccount.DeviceCredentials, password string) (localaccount.DeviceCredentials, error) {
	ctx := context.Background()
	return map[string]func(localaccount.DeviceCredentials, string) (localaccount.DeviceCredentials, error){
		"近期认证": func(held localaccount.DeviceCredentials, password string) (localaccount.DeviceCredentials, error) {
			step, err := h.a.StepUp.WithPassword(ctx, localaccount.PasswordStepUp{Flow: h.stepUp(id), Password: password, Device: held})
			if err != nil {
				return "", err
			}
			if step.State != localaccount.StepDone || step.Device != "" {
				h.t.Errorf("近期认证走完, 不发新凭据: %+v", step)
			}
			return held, nil
		},
		"改口令": func(held localaccount.DeviceCredentials, password string) (localaccount.DeviceCredentials, error) {
			out, err := h.a.Password.Change(ctx, localaccount.PasswordChange{UserID: id, Current: password, New: freshPassword, Device: held})
			if err != nil {
				return "", err
			}
			return out.Device, nil
		},
	}
}

// 账号被别人锁着: 登录着的本人在登录过的设备上照样改得了口令、做得了近期认证; 没带凭据、带着别的账号的, 照旧被限。
// 改完给出的新的一段要认, 同一台设备上别的账号的留着。
func TestReverify_账号被别人锁住时(t *testing.T) {
	for _, way := range []string{"近期认证", "改口令"} {
		h := newHarness(t, withDevices)
		id := h.user("alice", aliceMail, strongPassword)
		h.user("housemate", "", strongPassword)
		others := h.device("housemate", strongPassword)
		first, err := h.signInOn(others, "alice", strongPassword)
		if err != nil {
			t.Fatal(err)
		}
		h.clk.advance(time.Hour)
		h.lockAccount("alice")
		run := h.reverifyWays(id)[way]
		before := h.loginCount(localaccount.CounterLoginAccount, "alice")
		for _, held := range []localaccount.DeviceCredentials{"", others} {
			_, err := run(held, strongPassword)
			wantCode(t, err, localaccount.CodeThrottled)
		}
		after, err := run(first.Device, strongPassword)
		if err != nil {
			t.Fatalf("%s: 登录过的设备: %v", way, err)
		}
		if n := h.loginCount(localaccount.CounterLoginAccount, "alice"); n != before {
			t.Errorf("%s: 账号维度的计数 %d → %d", way, before, n)
		}
		password := map[string]string{"近期认证": strongPassword, "改口令": freshPassword}[way]
		h.lockAccount("housemate")
		for name, pw := range map[string]string{"alice": password, "housemate": strongPassword} {
			if _, err := h.signInOn(after, name, pw); err != nil {
				t.Errorf("%s 之后, 这台设备上的 %s 登不进: %v", way, name, err)
			}
		}
	}
}

// 改过口令之前签的凭据在这里同样不认: 与没带一样, 被账号维度限住。
func TestReverify_改口令之前签的不认(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", "", "the first passphrase")
	old := h.device("alice", "the first passphrase")
	h.clk.advance(time.Minute)
	if _, err := h.change(id, "the first passphrase", strongPassword, ""); err != nil {
		t.Fatal(err)
	}
	h.lockAccount("alice")
	for way, run := range h.reverifyWays(id) {
		if _, err := run(old, strongPassword); localaccount.CodeOf(err) != localaccount.CodeThrottled {
			t.Errorf("%s: %v", way, err)
		}
	}
}

// 登录着的人在自己的设备上输错: 计在设备自己的键上 (与登录同一份), 到门槛照样被限, 事件写明是设备; 不计账号维度。
func TestReverify_设备自己输错照样被限(t *testing.T) {
	for _, way := range []string{"近期认证", "改口令"} {
		h := newHarness(t, withDevices, func(c *localaccount.Config) { c.Policy.Flows.MaxFailures = 100 })
		id := h.user("alice", "", strongPassword)
		held := h.device("alice", strongPassword)
		run := h.reverifyWays(id)[way]
		for range h.a.ThrottleRules().Threshold {
			_, err := run(held, "wrong passphrase")
			wantCode(t, err, localaccount.CodeInvalidCredentials)
		}
		h.ev.reset()
		_, err := run(held, strongPassword)
		if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionAccount {
			t.Errorf("%s: %+v", way, e)
		}
		if ev, ok := h.ev.find(audit.LoginLocked); !ok || ev.Detail != localaccount.OnKnownDeviceForTest {
			t.Errorf("%s: 事件应写明是设备: %+v", way, ev)
		}
		_, err = h.signInOn(held, "alice", strongPassword)
		wantCode(t, err, localaccount.CodeThrottled)
		if n := h.loginCount(localaccount.CounterLoginAccount, "alice"); n != 0 {
			t.Errorf("%s: 账号维度计了 %d 次", way, n)
		}
	}
}

// 被限的是登录过的设备自己时, 登录的事件也写明; 账号维度被限的不写。
func TestDevice_被限的事件写明是设备(t *testing.T) {
	h := newHarness(t, withDevices)
	h.user("alice", "", strongPassword)
	held := h.device("alice", strongPassword)
	for want, d := range map[string]localaccount.DeviceCredentials{localaccount.OnKnownDeviceForTest: held, "": ""} {
		h.ev.reset()
		for range h.a.ThrottleRules().Threshold + 1 {
			_, _ = h.signInOn(d, "alice", "wrong passphrase")
		}
		if ev, ok := h.ev.find(audit.LoginLocked); !ok || ev.Detail != want {
			t.Errorf("login.locked 的 Detail = %q, 期望 %q", ev.Detail, want)
		}
	}
}
