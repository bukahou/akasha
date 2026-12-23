package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func TestRecovery_全流程(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.sessions.CreateSession(ctx, localaccount.SessionRecord{UserID: id, ExpiresAt: h.clk.now().Add(time.Hour)}, localaccount.RefreshHashes{Token: []byte("s1")}); err != nil {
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

// 找回只给已经有口令的账号: 没设过口令的 (管理员建号、本人还没凭设定码设), 与口令记录是认不出的值 (占位串) 的,
// 申请找回照样返回 nil、但不发码; 由管理员发设定码, 设过口令之后就能找回。
func TestRecovery_没有口令的账号不发码(t *testing.T) {
	ctx := context.Background()
	for name, stored := range map[string]string{"没设过口令": "", "占位串": "!", "认不出的哈希": "{SSHA}bm90LWEtaGFzaA=="} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			id := h.dir.add("bob", "bob@example.com", true, stored)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
				t.Fatalf("对外照样成功: %v", err)
			}
			h.wait()
			if sent := h.box.all(); len(sent) != 0 {
				t.Fatalf("没有口令的账号不该收到找回的信: %d 封", len(sent))
			}
			if h.ev.has(audit.VerificationSendFailed) {
				t.Fatal("不是故障, 不发 verification.send_failed")
			}
			// 管理员发设定码: 照样能设第一个口令, 之后能找回
			setup, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn})
			if err != nil {
				t.Fatal(err)
			}
			step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: setup.Identifier, Code: setup.Code, Password: strongPassword})
			mustDone(t, step, err, id)
			h.wait()                       // 上面两封通知先发完, 之后最近的一封就是找回码
			h.clk.advance(2 * time.Minute) // 同一个地址两次发码的间隔 (申请时没发信也计一次)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
				t.Fatal(err)
			}
			step, err = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: h.codeFor("bob@example.com"), NewPassword: "a brand new passphrase"})
			mustDone(t, step, err, id)
		})
	}
}

// 存着的口令认得出就算有口令, 哪怕凭它登录不了: 存量的 bcrypt 哈希、参数超过当前 4 倍 (登录时按认不出处理) 的 argon2id。
func TestRecovery_认得出的旧哈希照样能找回(t *testing.T) {
	ctx := context.Background()
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string]string{"bcrypt": string(legacy), "参数过大的 argon2id": argon2Row(strongPassword, 256*5, 1)} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			id := h.dir.add("bob", "bob@example.com", true, stored)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
				t.Fatal(err)
			}
			step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: h.codeFor("bob@example.com"), NewPassword: "a brand new passphrase"})
			mustDone(t, step, err, id)
		})
	}
}

// 申请找回时读不出口令 (存储故障): 对外照样成功、不发码, 留痕。
func TestRecovery_申请时读口令失败(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.user("alice", "alice@example.com", strongPassword)
	h.dir.failLoadPassword = true
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatalf("对外照样成功: %v", err)
	}
	h.wait()
	if n := len(h.box.all()); n != 0 {
		t.Fatalf("读不出有没有口令时不发码, 发了 %d 封", n)
	}
	if ev, ok := h.ev.find(audit.VerificationSendFailed); !ok || ev.Reason != string(messages.PurposeRecoverPassword) {
		t.Fatalf("存储故障要留痕: %+v", ev)
	}
}

// 发码之后口令被去掉 (管理员 RevokeNow): 手上的找回码不能再设口令, 与码不对同一个回答, 什么都不写; 只有设定码能设。
func TestRecovery_发码之后口令被去掉(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	setup, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
	if err != nil {
		t.Fatal(err)
	}
	h.wait()
	h.ev.reset()
	sent := len(h.box.all())
	_, err = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: "a brand new passphrase"})
	if !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("口令已被去掉: %v, 期望 invalid_code", err)
	}
	if rec := h.dir.password(id); rec.Hash != "" {
		t.Fatal("旧的找回码设上了口令")
	}
	h.ev.wantStaleRejected(t, id, "recover_password")
	h.wait()
	if h.ev.has(audit.PasswordReset) || h.ev.has(audit.SessionRevoked) || len(h.box.all()) != sent {
		t.Fatalf("被拒时什么都不做: 事件 %v, 信 %d → %d", h.ev.kinds(), sent, len(h.box.all()))
	}
	step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: setup.Identifier, Code: setup.Code, Password: "a brand new passphrase"})
	mustDone(t, step, err, id)
}

// 发码之后口令换过 (不论从哪条路): 手上的找回码作废, 与码不对同一个回答, 新口令、事件、信都不动。重新申请的码照样能用。
func TestRecovery_发码之后口令换过(t *testing.T) {
	const changed, late = "a brand new passphrase", "yet another passphrase"
	ctx := context.Background()
	for name, change := range map[string]func(t *testing.T, h *harness, id account.UserID){
		"本人改口令": func(t *testing.T, h *harness, id account.UserID) {
			if _, err := h.change(id, strongPassword, changed, ""); err != nil {
				t.Fatal(err)
			}
		},
		"登录后必须改口令": func(t *testing.T, h *harness, id account.UserID) {
			rec := h.dir.password(id)
			rec.MustChange = true
			h.dir.setPassword(id, rec)
			step, err := h.signIn("alice", strongPassword)
			if err != nil {
				t.Fatal(err)
			}
			step, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword(changed))
			mustDone(t, step, err, id)
		},
		"管理员立即作废旧口令, 本人凭设定码设了新的": func(t *testing.T, h *harness, id account.UserID) {
			setup, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
			if err != nil {
				t.Fatal(err)
			}
			step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: setup.Identifier, Code: setup.Code, Password: changed})
			mustDone(t, step, err, id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			id := h.user("alice", "alice@example.com", strongPassword)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
				t.Fatal(err)
			}
			old := h.codeFor("alice@example.com")
			change(t, h, id)
			h.wait()
			stored, sent := h.dir.password(id), len(h.box.all())
			h.ev.reset()

			_, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: old, NewPassword: late})
			if !errors.Is(err, localaccount.CodeInvalidCode) {
				t.Fatalf("口令换过之后旧的找回码: %v, 期望 invalid_code", err)
			}
			h.wait()
			if h.dir.password(id) != stored {
				t.Fatal("旧的找回码换掉了新口令")
			}
			h.ev.wantStaleRejected(t, id, "recover_password")
			if h.ev.has(audit.PasswordReset) || h.ev.has(audit.SessionRevoked) || len(h.box.all()) != sent {
				t.Fatalf("被拒时什么都不做: 事件 %v, 信 %d → %d", h.ev.kinds(), sent, len(h.box.all()))
			}

			h.clk.advance(2 * time.Minute)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
				t.Fatal(err)
			}
			step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: h.codeFor("alice@example.com"), NewPassword: late})
			mustDone(t, step, err, id)
		})
	}
}

// 登录时把存量哈希换成当前的 (口令没变) 也让手上的找回码作废: 码认的是存着的哈希。本人刚登录成功, 重新申请就有新码。
func TestRecovery_登录升级了存量哈希(t *testing.T) {
	ctx := context.Background()
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	id := h.dir.add("bob", "bob@example.com", true, string(legacy))
	start := func() string {
		t.Helper()
		if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "bob@example.com"}); err != nil {
			t.Fatal(err)
		}
		return h.codeFor("bob@example.com")
	}
	old := start()
	step, err := h.signIn("bob", strongPassword)
	mustDone(t, step, err, id)
	if h.dir.password(id).Hash == string(legacy) {
		t.Fatal("登录应把存量哈希换成当前的 (这条测试的前提)")
	}
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: old, NewPassword: "a brand new passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("哈希换过之后旧的找回码: %v, 期望 invalid_code", err)
	}
	h.clk.advance(2 * time.Minute)
	step, err = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "bob@example.com", Code: start(), NewPassword: "a brand new passphrase"})
	mustDone(t, step, err, id)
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
