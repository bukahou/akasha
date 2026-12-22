package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 登录过的设备申请找回, 同一个账号每天合计的上限。
const dailyOnDevices = 20

const malloryMail = "mallory@example.com"

// onDevicesKey 这个账号在登录过的设备上每天合计的计数键 (持久格式)。
func onDevicesKey(userID string) string { return "send:recover_password_day:\x00account:" + userID }

// signInAndStart 每次都重新登录 (换一份新的凭据), 再在这台设备上申请找回。
func (h *harness) signInAndStart(name, password, address string) error {
	h.t.Helper()
	step, err := h.signIn(name, password)
	if err != nil {
		h.t.Fatalf("登录 %s: %v", name, err)
	}
	err = h.startOn(step.Device, address)
	h.wait()
	return err
}

// 登录成功不限次, 每登录一次就是一份新凭据、一份新的设备名额: 按账号合计之后, 一个人用不光全站的, 也不能给本人不停寄信。
// 用用户名还是邮箱登录、写成大写小写, 都是同一份。
func TestSend_反复登录申请找回按账号合计(t *testing.T) {
	h := newHarness(t, withDevices, func(c *localaccount.Config) {
		c.Policy.Identifiers = []localaccount.IdentifierKind{localaccount.IdentifierUsername, localaccount.IdentifierEmail}
	})
	id := h.user("mallory", malloryMail, strongPassword)
	h.user("alice", aliceMail, strongPassword)
	names := []string{"mallory", malloryMail, "MALLORY", "mallory@EXAMPLE.com"}
	addresses := []string{malloryMail, "mallory@Example.Com"}
	sent := 0
	var refused error
	for i := range 60 {
		if err := h.signInAndStart(names[i%len(names)], strongPassword, addresses[i%len(addresses)]); err != nil {
			refused = err
		} else if refused != nil {
			t.Fatalf("第 %d 次又放行了", i+1)
		} else {
			sent++
		}
		h.clk.advance(time.Second)
	}
	if sent != dailyOnDevices || len(h.box.all()) != dailyOnDevices {
		t.Fatalf("放行 %d 次, 寄出 %d 封, 期望 %d", sent, len(h.box.all()), dailyOnDevices)
	}
	if n := h.loginCount(localaccount.CounterSendAddress, onDevicesKey(string(id))); n != dailyOnDevices {
		t.Errorf("被限的也计上了: %d", n)
	}
	h.from("198.51.100.20", func() {
		if err := h.startOn("", aliceMail); err != nil {
			t.Errorf("别人申请找回: %v", err)
		}
		if err := h.register("newbie", "newbie@example.com"); err != nil {
			t.Errorf("别人注册: %v", err)
		}
	})
	if err := h.signInAndStart("alice", strongPassword, aliceMail); err != nil {
		t.Errorf("别的账号在登录过的设备上: %v", err)
	}

	// 回答与这台设备自己的名额用完时一样, 说不出是哪一份
	perDevice := newHarness(t, withDevices)
	perDevice.user("mallory", malloryMail, strongPassword)
	held := perDevice.device("mallory", strongPassword)
	var own error
	for own == nil {
		own = perDevice.startOn(held, malloryMail)
		perDevice.wait()
		perDevice.clk.advance(11 * time.Minute)
	}
	if n := len(perDevice.box.all()); n != 10 {
		t.Fatalf("对照: 一台设备自己的每天 10 封, 放行了 %d", n)
	}
	a, b := wantCode(t, refused, localaccount.CodeThrottled), wantCode(t, own, localaccount.CodeThrottled)
	if a.Dimension != b.Dimension || a.Error() != b.Error() || a.RetryAfter <= 0 || a.RetryAfter > 24*time.Hour {
		t.Errorf("两种被限的回答不同: %v (%s, %v) 与 %v (%s, %v)", a, a.Dimension, a.RetryAfter, b, b.Dimension, b.RetryAfter)
	}

	// 一天之后恢复
	h.clk.advance(24 * time.Hour)
	if err := h.signInAndStart("mallory", strongPassword, malloryMail); err != nil {
		t.Errorf("一天之后: %v", err)
	}
	// 清理收得掉
	h.clk.advance(72 * time.Hour)
	if _, err := h.a.PurgeExpired(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := h.loginCount(localaccount.CounterSendAddress, onDevicesKey(string(id))); n != 0 {
		t.Errorf("过了保留期还留着: %d", n)
	}
}

// 没有这个账号有效凭据的人碰不到这份合计: 不带的、带着别的账号的、带着换口令之前的, 都用不掉。反过来, 这份用光了, 没带凭据的那份还在。
func TestSend_设备上的合计别人用不掉(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	h.user("mallory", malloryMail, strongPassword)
	count := func() int { return h.loginCount(localaccount.CounterSendAddress, onDevicesKey(string(id))) }

	stale := h.device("alice", strongPassword)
	h.clk.advance(time.Minute)
	step, err := h.recoverOn(stale, aliceMail, h.startRecovery(aliceMail), freshPassword)
	mustDone(t, step, err, id)
	theirs := h.device("mallory", strongPassword)
	h.exhaustSends(aliceMail)
	h.from(attacker, func() {
		for _, held := range []localaccount.DeviceCredentials{"", theirs, stale} {
			wantCode(t, h.startOn(held, aliceMail), localaccount.CodeThrottled)
		}
	})
	if n := count(); n != 0 {
		t.Fatalf("别人计进了账号的合计: %d", n)
	}
	h.clk.advance(48 * time.Hour)
	for i := range dailyOnDevices {
		if err := h.signInAndStart("alice", freshPassword, aliceMail); err != nil {
			t.Fatalf("本人在登录过的设备上第 %d 次: %v", i+1, err)
		}
	}
	wantCode(t, h.signInAndStart("alice", freshPassword, aliceMail), localaccount.CodeThrottled)
	if err := h.startOn("", aliceMail); err != nil {
		t.Errorf("没带凭据的那一份应当还在: %v", err)
	}
	if err := h.register("zed", aliceMail); err != nil {
		t.Errorf("别的用途的那一份应当还在: %v", err)
	}
}

// 在一台设备上连着点 (间隔不到 60 秒): 被设备自己的名额拦下的, 不占账号的合计。
func TestSend_设备上被拦下的不占合计(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	for range 30 {
		_ = h.startOn(held, aliceMail)
		h.clk.advance(time.Second)
	}
	h.wait()
	if n := h.loginCount(localaccount.CounterSendAddress, onDevicesKey(string(id))); n != 1 || len(h.box.all()) != 1 {
		t.Errorf("计了 %d 次, 寄出 %d 封, 期望各 1", n, len(h.box.all()))
	}
}

// 换口令之后旧凭据作废、得到新的, 合计接着原来的算: 不然每换一次口令又是一份。
func TestSend_设备上的合计不因换口令重来(t *testing.T) {
	h := newHarness(t, withDevices, withLinks)
	id := h.user("alice", aliceMail, strongPassword)
	password, sent := strongPassword, 0
	for i := range 2 * dailyOnDevices {
		if err := h.signInAndStart("alice", password, aliceMail); err != nil {
			wantCode(t, err, localaccount.CodeThrottled)
			continue
		}
		sent++
		next := []string{freshPassword, strongPassword}[i%2]
		step, err := h.recoverByLink(linkToken(t, h.lastRecovery()), next)
		mustDone(t, step, err, id)
		password = next
		h.clk.advance(2 * time.Second)
	}
	if sent != dailyOnDevices {
		t.Errorf("放行 %d 次, 期望 %d", sent, dailyOnDevices)
	}
}

// Policy.Send.PerAccountOnDevicesDaily 与同组各项一样: Limit 为负不生效, 写错时构造报错; 计数存储读不了时照样放行。
func TestSend_设备上的合计_策略与存储故障(t *testing.T) {
	with := func(w localaccount.SendWindow) func(c *localaccount.Config) {
		return func(c *localaccount.Config) { c.Policy.Send.PerAccountOnDevicesDaily = w }
	}
	for limit, want := range map[int]int{3: 3, -1: 30} {
		h := newHarness(t, withDevices, with(localaccount.SendWindow{Limit: limit, Window: 24 * time.Hour}))
		h.user("alice", aliceMail, strongPassword)
		sent := 0
		for range 30 {
			if h.signInAndStart("alice", strongPassword, aliceMail) == nil {
				sent++
			}
		}
		if sent != want {
			t.Errorf("上限 %d: 放行 %d 次, 期望 %d", limit, sent, want)
		}
	}
	if _, err := tryHarness(t, withDevices, with(localaccount.SendWindow{Limit: 3})); localaccount.CodeOf(err) != localaccount.CodeMisconfigured {
		t.Errorf("没有时长的窗口: %v", err)
	}
	h := newHarness(t, withDevices, with(localaccount.SendWindow{Limit: 1, Window: 24 * time.Hour}), func(c *localaccount.Config) {
		c.SendCounters = unreadableKey{CounterStore: c.LoginCounters, prefix: "send:recover_password_day:\x00account:"}
	})
	h.user("alice", aliceMail, strongPassword)
	for range 3 {
		if err := h.signInAndStart("alice", strongPassword, aliceMail); err != nil {
			t.Errorf("计数存储读不了时应当放行: %v", err)
		}
	}
	if !h.ev.has(audit.VerificationThrottleUnavailable) {
		t.Error("没有降级事件")
	}
}

// unreadableKey 以 prefix 开头的键读不了。
type unreadableKey struct {
	localaccount.CounterStore
	prefix string
}

func (s unreadableKey) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	if strings.HasPrefix(key, s.prefix) {
		return localaccount.CounterState{}, errors.New("计数存储坏了")
	}
	return s.CounterStore.PeekCounter(ctx, dim, key)
}
