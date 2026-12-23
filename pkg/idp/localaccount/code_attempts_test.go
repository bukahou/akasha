package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// 设定码猜不中 (128 位随机): 知道登录名的人不停交错码 (换着来源, 每个来源都没到它的门槛), 本人手里那张照样能用。
func TestSetupCode_别人交错码试不废(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	out, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
	if err != nil {
		t.Fatal(err)
	}
	accept := func(code string) error {
		_, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice", Code: code, Password: "the owner's new passphrase"})
		return err
	}
	threshold := h.a.ThrottleRules().SourceThreshold
	for i := range 3 * threshold {
		h.source = fmt.Sprintf("198.51.100.%d", i/(threshold-1))
		if err := accept("AAAA-BBBB"); !errors.Is(err, localaccount.CodeInvalidCode) {
			t.Fatalf("第 %d 次错码: %v", i+1, err)
		}
	}
	h.source = "203.0.113.50"
	if err := accept(out.Code); err != nil {
		t.Fatalf("本人手里的设定码被别人试废了: %v", err)
	}
}

// 同一个来源的错码仍由来源维度挡住; 六位的验证码照旧按码限次。
func TestSetupCode_同一来源照样被限_验证码照旧限次(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn}); err != nil {
		t.Fatal(err)
	}
	var err error
	for range h.a.ThrottleRules().SourceThreshold + 1 {
		_, err = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice", Code: "AAAA", Password: strongPassword})
	}
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("应是来源维度: %+v", e)
	}
	h.wait() // 发设定码的通知先送到, 下面取的才是找回码
	h.source = "203.0.113.50"
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	for range h.a.Policy().Codes.MaxAttempts {
		_, err := h.recover("alice@example.com", "000000", strongPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
	_, err = h.recover("alice@example.com", code, strongPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
}

// 先申请、再交错码: 有没有账号 (找回)、邮箱占没占 (注册), 请求路径上的存储往返都一样多 —— 第一次、码试到上限之后、
// 隔了一个累计窗口再来都是。
func TestLookups_申请之后交错码的往返次数(t *testing.T) {
	ctx := context.Background()
	calls := &callCounter{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Users = countedUsers{c.Users, calls}
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.Passwords = countedPasswords{c.Passwords, calls}
		c.Codes = countedCodes{c.Codes, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
		c.Policy.UsernameRequired = false
	})
	h.user("alice", "alice@example.com", strongPassword)
	flows := map[string]struct {
		start    func(address string) error
		complete func(address string)
	}{
		"找回": {
			func(address string) error {
				return h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: address})
			},
			func(address string) { _, _ = h.recover(address, "000000", strongPassword) },
		},
		"注册": {
			func(address string) error {
				return h.a.Registration.Start(ctx, localaccount.RegistrationStart{Email: address})
			},
			func(address string) {
				_, _ = h.a.Registration.Complete(ctx, localaccount.Registration{Email: address, Code: "000000", Password: strongPassword})
			},
		},
	}
	// 占位的键一天以前就有人用过, 真的那个今天才头一次错码 (累计按段计: 段不同, 要写的键数不同)
	for _, f := range flows {
		f.complete("alice@example.com")
		f.complete("nobody@example.com")
	}
	h.clk.advance(25 * time.Hour)
	for name, f := range flows {
		for round := range 3 { // 隔一个累计窗口再来
			got := map[string][]int32{}
			for _, address := range []string{"alice@example.com", "nobody@example.com"} {
				if err := f.start(address); err != nil {
					t.Fatal(err)
				}
				h.wait()
				for range h.a.Policy().Codes.MaxAttempts + 2 {
					calls.take()
					f.complete(address)
					got[address] = append(got[address], calls.take())
				}
			}
			a, b := got["alice@example.com"], got["nobody@example.com"]
			// 各次都比: 占位的那一份头一次用时另要写一行, 不算
			for i := range a {
				if i > 0 && a[i] != b[i] {
					t.Errorf("%s 第 %d 轮第 %d 次错码: 邮箱有账号 %d 次、没有 %d 次存储往返", name, round+1, i+1, a[i], b[i])
				}
			}
			h.clk.advance(25 * time.Hour)
		}
	}
}

// 没有码时的占位计数只占固定的几个键: 换着地址灌, 挤不掉别人的累计失败。
func TestLookups_占位的计数不挤掉别人的(t *testing.T) {
	const capacity = 200
	h := newHarness(t, func(c *localaccount.Config) {
		c.LoginCounters = memstore.NewCounters(memstore.WithMaxEntries(capacity), memstore.WithClock(c.Clock))
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
	})
	h.user("alice", "alice@example.com", strongPassword)
	fail := func(address string) {
		_, err := h.recover(address, "000000", strongPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
	// 本人的码跨重发累计错满: 之后的新码也不认
	for range 2 {
		if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
			t.Fatal(err)
		}
		h.wait()
		for range h.a.Policy().Codes.MaxAttempts {
			fail("alice@example.com")
		}
		h.clk.advance(2 * time.Minute)
	}
	for i := range 5 * capacity {
		fail(fmt.Sprintf("nobody-%d@example.com", i))
	}
	if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	_, err := h.recover("alice@example.com", h.codeFor("alice@example.com"), strongPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
}
