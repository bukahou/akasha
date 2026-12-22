package localaccount_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

var testDeviceKey = []byte("device-key-device-key-device-key")

func withDevices(c *localaccount.Config) {
	c.Keys.Devices = localaccount.KeySet{Current: testDeviceKey}
}

// signInOn 带着设备上存着的凭据登录。
func (h *harness) signInOn(held localaccount.DeviceCredentials, name, password string) (*localaccount.Step, error) {
	return h.a.SignIn.WithPassword(context.Background(), localaccount.PasswordSignIn{Identifier: name, Password: password, Device: held})
}

// device 在一台新设备上登录一次, 得到它的凭据。
func (h *harness) device(name, password string) localaccount.DeviceCredentials {
	h.t.Helper()
	step, err := h.signIn(name, password)
	if err != nil || step.Device == "" {
		h.t.Fatalf("登录走完应给出设备凭据: %+v, %v", step, err)
	}
	return step.Device
}

// lockAccount 别人在别处把账号维度打满。
func (h *harness) lockAccount(name string) {
	h.t.Helper()
	mine := h.source
	h.source = "198.51.100.66"
	defer func() { h.source = mine }()
	for range 2 * h.a.ThrottleRules().Threshold {
		_, _ = h.signIn(name, "wrong passphrase")
	}
	_, err := h.signIn(name, strongPassword)
	wantCode(h.t, err, localaccount.CodeThrottled)
}

func (h *harness) loginCount(dim localaccount.CounterDimension, key string) int {
	h.t.Helper()
	st, err := h.counters.PeekCounter(context.Background(), dim, key)
	if err != nil {
		h.t.Fatal(err)
	}
	return st.Count
}

// 别人把账号维度打满: 新设备被限, 登录过的设备照样登得进; 本人登录成功不清账号维度 (清了的话, 对方就得到一轮新的次数)。
func TestDevice_账号被别人锁住时照样登(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", "alice@example.com", strongPassword)
	held := h.device("alice", strongPassword)
	h.lockAccount("alice")
	before := h.loginCount(localaccount.CounterLoginAccount, "alice")
	for range 3 { // 换成新的之后接着用
		step, err := h.signInOn(held, "alice", strongPassword)
		mustDone(t, step, err, id)
		if step.Device == "" || step.Device == held {
			t.Fatal("每次走完登录都应换一份新的")
		}
		held = step.Device
	}
	if after := h.loginCount(localaccount.CounterLoginAccount, "alice"); after != before || before == 0 {
		t.Errorf("账号维度的计数 %d → %d", before, after)
	}
	_, err := h.signIn("alice", strongPassword)
	wantCode(t, err, localaccount.CodeThrottled)
}

// 设备自己输错照样在同一个门槛处被限、回答也相同; 不影响账号维度, 也不计来源。登录成功清掉这台设备自己的。
func TestDevice_自己输错照样被限(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", "alice@example.com", strongPassword)
	held := h.device("alice", strongPassword)
	threshold := h.a.ThrottleRules().Threshold
	fail := func(n int) {
		t.Helper()
		for i := range n {
			if _, err := h.signInOn(held, "alice", "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
				t.Fatalf("第 %d 次: %v", i+1, err)
			}
		}
	}
	fail(threshold - 1)
	step, err := h.signInOn(held, "alice", strongPassword)
	mustDone(t, step, err, id)
	fail(threshold) // 上一次成功清掉了: 旧的那份从头计
	_, err = h.signInOn(held, "alice", strongPassword)
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionAccount || e.RetryAfter <= 0 {
		t.Errorf("被限的回答与账号维度的相同: %+v", e)
	}
	if a, s := h.loginCount(localaccount.CounterLoginAccount, "alice"), h.loginCount(localaccount.CounterLoginSource, h.source); a != 0 || s != 0 {
		t.Errorf("账号维度计了 %d 次, 来源维度 %d 次", a, s)
	}
	step, err = h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	h.clk.advance(h.a.ThrottleRules().DecayInterval)
	step, err = h.signInOn(held, "alice", strongPassword) // 照样衰减
	mustDone(t, step, err, id)
}

// 共用出口的别人把来源维度打满: 登录过的设备照样登。
func TestDevice_来源被限时照样登(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", "alice@example.com", strongPassword)
	held := h.device("alice", strongPassword)
	for i := range h.a.ThrottleRules().SourceThreshold {
		_, _ = h.signIn(fmt.Sprintf("nobody-%d", i), "wrong passphrase")
	}
	_, err := h.signIn("alice", strongPassword)
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("对照: 新设备应被来源维度限住: %+v", e)
	}
	step, err := h.signInOn(held, "alice", strongPassword)
	mustDone(t, step, err, id)
}

// 来源的次数多到要人机验证时: 登录过的设备不要求; 凭据是别的账号的照样要求。策略是「总是要」时都要。
func TestDevice_不因来源要求人机验证(t *testing.T) {
	for _, mode := range []localaccount.ChallengeSignInMode{localaccount.ChallengeSignInAfterSourceHalf, localaccount.ChallengeSignInAlways} {
		h := newHarness(t, withDevices, func(c *localaccount.Config) { c.Policy.Challenge.SignIn = localaccount.ChallengeSignInNever })
		alice := h.user("alice", "", strongPassword)
		h.user("bob", "", strongPassword)
		mine, others := h.device("alice", strongPassword), h.device("bob", strongPassword)
		strict := newHarness(t, withDevices, func(c *localaccount.Config) {
			c.Challenge, c.Policy.Challenge.SignIn = rejectAllChallenges{}, mode
		})
		strict.dir.rows, strict.clk = h.dir.rows, h.clk
		for i := range strict.a.ThrottleRules().SourceThreshold / 2 {
			if err := bump(strict, localaccount.CounterLoginSource, strict.source); err != nil {
				t.Fatal(i, err)
			}
		}
		for _, held := range []localaccount.DeviceCredentials{"", others} {
			_, err := strict.signInOn(held, "alice", strongPassword)
			wantCode(t, err, localaccount.CodeChallengeFailed)
		}
		step, err := strict.signInOn(mine, "alice", strongPassword)
		if mode == localaccount.ChallengeSignInAlways {
			wantCode(t, err, localaccount.CodeChallengeFailed)
		} else {
			mustDone(t, step, err, alice)
		}
	}
}

type rejectAllChallenges struct{}

func (rejectAllChallenges) VerifyChallenge(context.Context, localaccount.ChallengeRequest) error {
	return fmt.Errorf("没有通过")
}

func bump(h *harness, dim localaccount.CounterDimension, key string) error {
	_, err := h.counters.BumpCounter(context.Background(), dim, key, h.clk.now(), localaccount.CounterDecay{Interval: h.a.ThrottleRules().DecayInterval, Ceiling: 60})
	return err
}

// 无效的凭据 (别的账号的、过期的、改过的、太长的、不像样的) 与没带完全一样: 登录、完成找回的回答与存储往返都相同, 有没有账号也相同。
func TestDevice_无效的凭据与没带一样(t *testing.T) {
	ctx := context.Background()
	calls := &callCounter{}
	h := newHarness(t, withDevices, func(c *localaccount.Config) {
		c.Users = countedUsers{c.Users, calls}
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.Passwords = countedPasswords{c.Passwords, calls}
		c.Codes = countedCodes{c.Codes, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
		c.Policy.Login.Threshold, c.Policy.Login.Ceiling, c.Policy.Login.SourceThreshold = 1000, 1001, 1000
	})
	h.user("alice", "alice@example.com", strongPassword)
	h.user("bob", "bob@example.com", strongPassword)
	expired := h.device("alice", strongPassword)
	h.clk.advance(localaccount.DeviceCredentialsMaxAge)
	others := h.device("bob", strongPassword)
	mine := string(h.device("alice", strongPassword))
	tampered := localaccount.DeviceCredentials(mine[:10] + map[bool]string{true: "B", false: "A"}[mine[10] == 'A'] + mine[11:])
	tooLong := localaccount.DeviceCredentials(mine + strings.Repeat(".x", localaccount.MaxDeviceCredentialsBytes))
	held := map[string]localaccount.DeviceCredentials{"没带": "", "别的账号的": others, "过期的": expired, "改过的": tampered, "太长的": tooLong, "不像样的": "a.b.c"}
	flows := map[string]func(name string, d localaccount.DeviceCredentials) error{
		"登录": func(name string, d localaccount.DeviceCredentials) error {
			_, err := h.signInOn(d, name, "wrong passphrase")
			return err
		},
		"完成找回": func(name string, d localaccount.DeviceCredentials) error {
			_, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: name + "@example.com", Code: "000000", NewPassword: strongPassword, Device: d})
			return err
		},
	}
	for i := range 40 { // 占位的那几份先都用过
		_ = flows["完成找回"](fmt.Sprintf("nobody-%d", i), "")
	}
	for flow, run := range flows {
		type outcome struct {
			code  localaccount.Code
			calls int32
		}
		var want *outcome
		for kind, d := range held {
			for _, name := range []string{"alice", "nobody"} {
				calls.take()
				err := run(name, d)
				got := outcome{localaccount.CodeOf(err), calls.take()}
				h.wait()
				if want == nil {
					want = &got
				} else if got != *want {
					t.Errorf("%s, 凭据是%s, 登录名 %s: %+v, 期望 %+v", flow, kind, name, got, *want)
				}
			}
		}
	}
}

// 走完登录的每一条路都给出凭据; 有待办的走完待办才给; 别的账号的那几份留着。近期认证不给。
func TestDevice_走完登录的每条路都给(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, withDevices)
	h.user("housemate", "", strongPassword)
	shared := h.device("housemate", strongPassword)
	check := func(path, name, password string, step *localaccount.Step, err error) {
		t.Helper()
		if err != nil || step.State != localaccount.StepDone {
			t.Fatalf("%s: %+v, %v", path, step, err)
		}
		for who, pw := range map[string]string{name: password, "housemate": strongPassword} {
			h.lockAccount(who)
			if _, err := h.signInOn(step.Device, who, pw); err != nil {
				t.Errorf("%s 走完之后, 这台设备上的 %s 登不进: %v", path, who, err)
			}
			h.clk.advance(2 * time.Hour)
		}
	}
	if err := h.register("reg", "reg@example.com"); err != nil {
		t.Fatal(err)
	}
	out, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "reg", Email: "reg@example.com", Code: h.codeFor("reg@example.com"), Password: strongPassword, Device: shared})
	if err != nil {
		t.Fatal(err)
	}
	check("注册", "reg", strongPassword, out.Step, err)

	h.user("rec", "rec@example.com", strongPassword)
	step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "rec@example.com", Code: h.startRecovery("rec@example.com"), NewPassword: "the new passphrase", Device: shared})
	check("找回", "rec", "the new passphrase", step, err)

	id := h.dir.add("setup", "", false, "")
	code, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), localaccount.SetupInvite, localaccount.SetupReturn))
	if err != nil {
		t.Fatal(err)
	}
	step, err = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "setup", Code: code.Code, Password: strongPassword, Device: shared})
	check("凭设定码", "setup", strongPassword, step, err)

	id = h.user("todo", "", strongPassword)
	h.dir.setMustChange(id)
	step, err = h.signInOn(shared, "todo", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction || step.Device != "" {
		t.Fatalf("还有待办时不给: %+v, %v", step, err)
	}
	step, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("the changed passphrase").WithDevice(shared))
	check("做完待办", "todo", "the changed passphrase", step, err)

	stale := h.proof(id)
	h.clk.advance(time.Hour)
	step, err = h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: stale})
	if err != nil {
		t.Fatal(err)
	}
	if step, err = h.a.StepUp.WithPassword(ctx, localaccount.PasswordStepUp{Flow: step.Flow, Password: "the changed passphrase"}); err != nil || step.State != localaccount.StepDone || step.Device != "" {
		t.Errorf("近期认证不给设备凭据: %+v, %v", step, err)
	}
}

// 没给密钥时什么都不变: 不给凭据, 带了也不看。
func TestDevice_没开(t *testing.T) {
	on := newHarness(t, withDevices)
	on.user("alice", "", strongPassword)
	held := on.device("alice", strongPassword)
	off := newHarness(t)
	off.dir.rows = on.dir.rows
	step, err := off.signIn("alice", strongPassword)
	if err != nil || step.Device != "" {
		t.Fatalf("没开时不给: %+v, %v", step, err)
	}
	off.lockAccount("alice")
	_, err = off.signInOn(held, "alice", strongPassword)
	wantCode(t, err, localaccount.CodeThrottled)
}

// 打印出来的是占位文字: 日志里写了整个请求、整个 Step 也看不到凭据。
func TestDevice_打印的是占位文字(t *testing.T) {
	h := newHarness(t, withDevices)
	h.user("alice", "", strongPassword)
	step, err := h.signIn("alice", strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	secret := string(step.Device)
	req := localaccount.PasswordSignIn{Identifier: "alice", Device: step.Device}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "device", step.Device, "step", *step, "req", req)
	printed := log.String() + fmt.Sprintf("%v %+v %#v %s %q %v", step.Device, *step, req, step.Device, step.Device, localaccount.NewPassword("x").WithDevice(step.Device))
	if strings.Contains(printed, secret[:20]) || !strings.Contains(printed, "设备凭据") {
		t.Errorf("打印露出了凭据: %s", printed)
	}
	for _, ev := range h.ev.list {
		if strings.Contains(fmt.Sprintf("%+v", ev), secret[:20]) {
			t.Errorf("事件里有凭据: %+v", ev)
		}
	}
}

// 密钥太短时构造失败; 没给时启动日志提醒一句。
func TestNewAccounts_设备凭据的密钥(t *testing.T) {
	for _, keys := range []localaccount.KeySet{{Current: testDeviceKey[:31]}, {Current: testDeviceKey, Previous: [][]byte{testDeviceKey[:31]}}, {Previous: [][]byte{testDeviceKey}}} {
		_, err := tryHarness(t, func(c *localaccount.Config) { c.Keys.Devices = keys })
		wantCode(t, err, localaccount.CodeMisconfigured)
	}
	for _, on := range []bool{false, true} {
		var log strings.Builder
		newHarness(t, func(c *localaccount.Config) {
			c.Logger = slog.New(slog.NewTextHandler(&log, nil))
			if on {
				withDevices(c)
			}
		})
		if got := strings.Contains(log.String(), "localaccount.devices_key_missing"); got == on {
			t.Errorf("给了密钥 = %v, 提醒了 = %v", on, got)
		}
	}
}
