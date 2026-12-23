package localaccount_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

const aliceMail, freshPassword = "alice@example.com", "the owner's fresh passphrase"

func (h *harness) startOn(held localaccount.DeviceCredentials, address string) error {
	return h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: address, Device: held})
}

func (h *harness) recoverOn(held localaccount.DeviceCredentials, address, code, password string) (*localaccount.Step, error) {
	return h.a.Recovery.Complete(context.Background(), localaccount.RecoveryCompletion{Address: address, Code: code, NewPassword: password, Device: held})
}

// from 从另一个来源做一件事 (对方)。
func (h *harness) from(source string, f func()) {
	mine := h.source
	h.source = source
	defer func() { h.source = mine }()
	f()
}

const attacker = "198.51.100.66"

// exhaustSends 对方替他申请, 把这个地址当天的发信名额用光。
func (h *harness) exhaustSends(address string) {
	h.t.Helper()
	h.from(attacker, func() {
		for range 200 {
			if err := h.startOn("", address); err != nil && h.a.Policy().Send.PerAddressDaily.Limit <= h.loginCount(localaccount.CounterSendAddress, "send:recover_password_day:"+address) {
				h.wait()
				return
			}
			h.clk.advance(time.Minute)
		}
		h.t.Fatal("名额没有用光")
	})
}

// exhaustCodes 对方交错码, 把这个地址的累计失败打满: 按地址记的码一律无效。
func (h *harness) exhaustCodes(address string) {
	h.t.Helper()
	h.from(attacker, func() {
		for range 2 {
			if err := h.startOn("", address); err != nil {
				h.t.Fatal(err)
			}
			h.wait()
			for range h.a.Policy().Codes.MaxAttempts {
				_, err := h.recover(address, "000000", strongPassword)
				wantCode(h.t, err, localaccount.CodeInvalidCode)
			}
			h.clk.advance(5 * time.Minute)
		}
	})
}

// 对方把发信名额用光: 登录过的设备照样申请得到、完成得了。对照: 没带凭据的被限。
func TestRecoveryDevice_名额单独一份(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	h.exhaustSends(aliceMail)
	wantCode(t, h.startOn("", aliceMail), localaccount.CodeThrottled)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	step, err := h.recoverOn(held, aliceMail, h.codeFor(aliceMail), freshPassword)
	mustDone(t, step, err, id)
	if step.Device == "" {
		t.Error("找回走完应给出新的凭据")
	}
}

// 共用出口的别人把这个来源的发信名额用光: 登录过的设备照样申请得到。
func TestRecoveryDevice_不看来源的发信名额(t *testing.T) {
	h := newHarness(t, withDevices)
	h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	for i := range h.a.Policy().Send.PerSource.Limit {
		if err := h.startOn("", fmt.Sprintf("nobody-%d@example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	if e := wantCode(t, h.startOn("", aliceMail), localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("对照: %+v", e)
	}
	if err := h.startOn(held, aliceMail); err != nil {
		t.Error(err)
	}
	h.codeFor(aliceMail)
}

// 设备自己的名额与按地址的相同: 有间隔、有上限; 全站的发信总量照样计。
func TestRecoveryDevice_自己的名额也有上限(t *testing.T) {
	h := newHarness(t, withDevices, func(c *localaccount.Config) {
		c.Policy.Send.Global = localaccount.SendWindow{Limit: 5, Window: 48 * time.Hour}
	})
	h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	if e := wantCode(t, h.startOn(held, aliceMail), localaccount.CodeThrottled); e.Dimension != localaccount.DimensionAddress {
		t.Errorf("间隔: %+v", e)
	}
	for range 4 {
		h.clk.advance(5 * time.Minute)
		if err := h.startOn(held, aliceMail); err != nil {
			t.Fatal(err)
		}
	}
	h.clk.advance(time.Hour)
	if e := wantCode(t, h.startOn(held, aliceMail), localaccount.CodeThrottled); e.Dimension != localaccount.DimensionGlobal {
		t.Errorf("全站的总量应照样计: %+v", e)
	}
	if n := h.loginCount(localaccount.CounterSendAddress, "send:recover_password_day:"+aliceMail); n != 0 {
		t.Errorf("设备的申请计进了地址的名额 %d 次", n)
	}
}

// 对方替他申请不顶掉他手里的那张, 把按地址的码试废也不影响; 设备自己的那张照旧限次。
func TestRecoveryDevice_码与试错单独一份(t *testing.T) {
	h := newHarness(t, withDevices, func(c *localaccount.Config) { c.Policy.Codes.TTL = time.Hour })
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	h.exhaustCodes(aliceMail)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	mine := h.codeFor(aliceMail)
	h.exhaustCodes(aliceMail)
	_, err := h.recover(aliceMail, mine, freshPassword)
	wantCode(t, err, localaccount.CodeInvalidCode) // 不带凭据: 核对的不是那一张
	step, err := h.recoverOn(held, aliceMail, mine, freshPassword)
	mustDone(t, step, err, id)

	h.wait() // 找回完成的通知先寄完
	held = step.Device
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	mine = h.codeFor(aliceMail)
	for range h.a.Policy().Codes.MaxAttempts {
		_, err := h.recoverOn(held, aliceMail, "000000", strongPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
	_, err = h.recoverOn(held, aliceMail, mine, strongPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
}

// 申请时没带凭据 (或在别的设备上申请的), 完成时带了: 照样认得。
func TestRecoveryDevice_申请时没带凭据(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	step, err := h.recoverOn(held, aliceMail, h.startRecovery(aliceMail), freshPassword)
	mustDone(t, step, err, id)
}

// 共用出口的别人把来源维度打满: 登录过的设备照样完成得了, 它自己交错也不计进来源维度。
func TestRecoveryDevice_来源被限时照样完成(t *testing.T) {
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor(aliceMail)
	_, err := h.recoverOn(held, aliceMail, "000000", strongPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
	if n := h.loginCount(localaccount.CounterLoginSource, h.source); n != 0 {
		t.Errorf("计进了来源维度 %d 次", n)
	}
	for range h.a.ThrottleRules().SourceThreshold {
		if err := bump(h, localaccount.CounterLoginSource, h.source); err != nil {
			t.Fatal(err)
		}
	}
	_, err = h.recover(aliceMail, code, freshPassword)
	wantCode(t, err, localaccount.CodeThrottled)
	step, err := h.recoverOn(held, aliceMail, code, freshPassword)
	mustDone(t, step, err, id)
}

// 发码之后邮箱换了: 设备上的那张同样作废。
func TestRecoveryDevice_发码之后换了邮箱(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, withDevices)
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor(aliceMail)
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "new@example.org", Verified: true}); err != nil {
		t.Fatal(err)
	}
	_, err := h.recoverOn(held, "new@example.org", code, freshPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
}

// savedCodes 记下交给码存储的每一条。
type savedCodes struct {
	localaccount.CodeStore
	recs []localaccount.CodeRecord
}

func (s *savedCodes) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	s.recs = append(s.recs, rec)
	return s.CodeStore.IssueCode(ctx, rec, hash)
}

// 注销按用户编号删码, 设备名下的码与链接删不到: 留下的行里没有这个人的地址, 也用不了 —— 同一个邮箱重新注册了也一样。
func TestRecovery_注销之后留下的行(t *testing.T) {
	ctx := context.Background()
	saved := &savedCodes{}
	h := newHarness(t, withDevices, withLinks, func(c *localaccount.Config) { saved.CodeStore, c.Codes = c.Codes, saved })
	id := h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	h.wait()
	mail := h.box.last(t, aliceMail)
	if len(saved.recs) != 2 {
		t.Fatalf("应写了链接与码两条: %d", len(saved.recs))
	}
	for _, rec := range saved.recs {
		if strings.Contains(rec.Subject+rec.Payload, "alice@") || strings.Contains(rec.Subject+rec.Payload, string(linkToken(t, mail))) {
			t.Errorf("行里有地址或随机串的明文: %+v", rec)
		}
	}
	if _, err := h.a.Admin.DeleteAccount(ctx, id, localaccount.DeleteHooks{}); err != nil {
		t.Fatal(err)
	}
	for _, again := range []bool{false, true} {
		if again {
			h.user("alice2", aliceMail, strongPassword)
		}
		_, err := h.recoverOn(held, aliceMail, mail.Code, freshPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
		_, err = h.recoverByLink(linkToken(t, mail), freshPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
}

// gatedUsers 挂上 gate 之后, 读用户卡到它关上。
type gatedUsers struct {
	localaccount.UserReader
	gate *atomic.Pointer[chan struct{}]
}

func (u gatedUsers) GetLocalUser(ctx context.Context, id account.UserID) (*account.User, error) {
	if g := u.gate.Load(); g != nil {
		<-*g
	}
	return u.UserReader.GetLocalUser(ctx, id)
}

// 申请找回: 无效的凭据与没带的回答相同; 存储往返不随账号在不在而变。
func TestRecoveryDevice_无效的凭据看不出账号在不在(t *testing.T) {
	calls := &callCounter{}
	var block atomic.Pointer[chan struct{}]
	h := newHarness(t, withDevices, func(c *localaccount.Config) {
		c.Users = gatedUsers{c.Users, &block}
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
	})
	h.user("alice", aliceMail, strongPassword)
	h.user("bob", "bob@example.com", strongPassword)
	others := h.device("bob", strongPassword)
	// 只数请求路径上的: 请求之外那一段 (读口令起) 卡到数完再放
	gate := make(chan struct{})
	block.Store(&gate)
	defer func() { close(gate); h.wait() }()
	for _, round := range []string{"放行", "被限"} {
		var got []int32
		for _, address := range []string{aliceMail, "nobody@example.com"} {
			calls.take()
			err := h.startOn(others, address)
			got = append(got, calls.take())
			if (err == nil) != (round == "放行") {
				t.Fatalf("%s %s: %v", round, address, err)
			}
		}
		if got[0] != got[1] || got[0] == 0 {
			t.Errorf("%s: 有账号 %d 次、没有 %d 次存储往返", round, got[0], got[1])
		}
	}
}
