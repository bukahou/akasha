package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func TestRecovery_全流程(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.sessions.CreateSession(ctx, localaccount.SessionRecord{UserID: id, ExpiresAt: h.clk.now().Add(time.Hour)}, []byte("s1")); err != nil {
		t.Fatal(err)
	}
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	if m := h.box.last(t, "alice@example.com"); m.Purpose != messages.PurposeRecoverPassword {
		t.Fatalf("找回码的信: %+v", m)
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: "000000", NewPassword: "a brand new passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码不对: %v", err)
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "short"}); !errors.Is(err, localaccount.CodePasswordRejected) {
		t.Fatalf("新口令照样过策略: %v", err)
	}
	h.clk.advance(time.Second)
	step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "a brand new passphrase"})
	auth := mustDone(t, step, err, id)
	if auth.Methods[0] != localaccount.MethodEmailCode {
		t.Fatalf("找回记为邮箱验证码: %+v", auth)
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Fatal("找回之后全部会话应被踢掉")
	}
	if epoch, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); !ok || !epoch.After(h.clk.now()) {
		t.Fatal("吊销纪元应推进")
	}
	if ev, ok := h.ev.find(audit.PasswordReset); !ok || ev.UserID != id || ev.Count != 1 {
		t.Fatalf("password.reset: %+v", ev)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeRecoveryCompleted {
		t.Fatalf("找回完成要通知本人: %+v", m)
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "yet another passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码只能用一次: %v", err)
	}
	step, err = h.signIn("alice", "a brand new passphrase")
	mustDone(t, step, err, id)
}

// 对外永远成功: 不存在的地址、没验证过的地址、停用的账号、存储故障都返回 nil, 也不发任何信。
func TestRecovery_对外永远成功(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	hash, _ := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
	h.dir.add("bob", "bob@example.com", false, hash)
	off := h.user("carol", "carol@example.com", strongPassword)
	h.dir.setEnabled(off, false)
	for _, addr := range []string{"nobody@example.com", "bob@example.com", "carol@example.com", "not an address"} {
		if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: addr}); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	h.dir.failFind = true
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "dave@example.com"}); err != nil {
		t.Fatalf("存储故障也返回 nil: %v", err)
	}
	h.wait()
	if n := len(h.box.all()); n != 0 {
		t.Fatalf("一封信都不该发, 发了 %d 封", n)
	}
	if !h.ev.has(audit.VerificationSendFailed) {
		t.Fatal("存储故障要留痕")
	}
	h.dir.failFind = false
	// 没验证过的地址也不能拿来完成
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: "123456", NewPassword: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("没验证过的地址: %v", err)
	}
}

// 发信没配或此刻不可用: 在任何查找之前就说出来。
func TestRecovery_发信不可用时先说(t *testing.T) {
	h := newHarness(t)
	h.box.down = true
	if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"}); !errors.Is(err, localaccount.CodeDeliveryUnavailable) || h.dir.finds != 0 {
		t.Fatalf("发信不可用: %v (查了 %d 次)", err, h.dir.finds)
	}
}

// 被锁的账号走完找回能马上用新口令登录 (找回清零账号维度的计数); 没走完 (码错、过期) 不清零。
func TestRecovery_完成时清零账号维度的计数(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	lock := func() {
		for i := range 10 {
			h.source = "203.0.113." + string(rune('a'+i))
			_, _ = h.signIn("alice", "wrong password!")
		}
		h.source = "203.0.113.7"
		if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
			t.Fatalf("准备: 应已锁住: %v", err)
		}
	}
	lock()
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: "000000", NewPassword: "a brand new passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatal(err)
	}
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("码错的找回不清零: %v", err)
	}
	step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "a brand new passphrase"})
	mustDone(t, step, err, id)
	for _, name := range []string{"alice", "alice@example.com"} {
		step, err = h.signIn(name, "a brand new passphrase")
		mustDone(t, step, err, id)
	}

	// 码过期: 不清零 (衰减调慢, 免得等码过期的这段时间里计数自己衰减下去)
	slow := newHarness(t, func(c *localaccount.Config) { c.Policy.Login.DecayInterval = time.Hour })
	slow.user("alice", "alice@example.com", strongPassword)
	for range 10 {
		_, _ = slow.signIn("alice", "wrong password!")
	}
	if err := slow.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code = slow.codeFor("alice@example.com")
	slow.clk.advance(11 * time.Minute)
	if _, err := slow.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "the third passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("过期的码: %v", err)
	}
	if st, _ := slow.counters.PeekCounter(ctx, localaccount.CounterLoginAccount, "alice"); st.Count != 10 {
		t.Fatalf("过期的找回不清零: 计数 %d", st.Count)
	}
	if _, err := slow.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("仍处于退避中: %v", err)
	}
}

// 申请与完成之间地址被换了: 码发往的地址已不是这个账号此刻的已验证邮箱 → 拒绝。
func TestRecovery_申请与完成之间地址被换(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "old@example.com", strongPassword)
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "old@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("old@example.com")
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "new@example.com", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "new@example.com", Code: code, NewPassword: "a brand new passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码发往旧地址: %v", err)
	}
	if !h.ev.has(audit.RecoveryAddressChanged) {
		t.Fatal("应发 recovery.address_changed")
	}
}

// 只有上游身份的账号: 默认能经找回加口令 (等于加一种登录方式); 策略不许时什么都不发。
func TestRecovery_只有上游身份的账号(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.dir.add("bob", "bob@example.com", true, "")
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: h.codeFor("bob@example.com"), NewPassword: strongPassword})
	mustDone(t, step, err, id)

	strict := newHarness(t, func(c *localaccount.Config) { c.Policy.NoPasswordOnUpstreamAccounts = true })
	strict.dir.add("bob", "bob@example.com", true, "")
	if err := strict.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	strict.wait()
	if n := len(strict.box.all()); n != 0 {
		t.Fatalf("策略不许时不发码, 发了 %d 封", n)
	}
}

// 码发出之后地址变成了「没验证过」(应用撤销了验证): 不能拿它完成找回。
func TestRecovery_完成时地址必须仍是已验证的(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "a brand new passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("地址已不是已验证的: %v", err)
	}
}
