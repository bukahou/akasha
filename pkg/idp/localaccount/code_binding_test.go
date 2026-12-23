package localaccount_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 码绑着发出那一刻的事实 (寄往的地址、凭的理由); 之后变了的不认, 不合格的新口令也不把码用掉。

// 改邮箱: 旧地址的确认码发出之后, 旧地址又换了 → 那个码证明不了现在这个地址的主人同意, 拒绝, 什么都不写。
func TestEmailChange_旧地址的确认码之后旧地址又变了(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.ConfirmOldEmail = true })
	id := h.user("alice", "old@example.com", strongPassword)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"); err != nil {
		t.Fatal(err)
	}
	newCode, oldCode := h.codeFor("new@example.org"), h.box.last(t, "old@example.com").Code
	verified := localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "other@example.net", Verified: true}
	if err := h.dir.SaveIdentifier(ctx, id, verified); err != nil {
		t.Fatal(err)
	}
	_, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: newCode, OldAddressCode: oldCode})
	wantCode(t, err, localaccount.CodeInvalidCode)
	if addr, _ := h.emailOf(id); addr != "other@example.net" {
		t.Errorf("被拒之后邮箱成了 %s", addr)
	}
}

// 账号同时有没验证的与验证过的邮箱: 验证过的才是「现在的邮箱」, 发往没验证那个地址的码不再认。
func TestSignIn_验邮箱时账号另有验证过的(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.RequireVerifiedEmail = true })
	hash, err := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	h.dir.addIdentifier(h.dir.add("alice", "", false, hash), localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "first@example.com"})
	step, err := h.signIn("alice", strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, localaccount.VerificationCodeRequest{Flow: step.Flow}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("first@example.com")
	id := account.UserID("u-1")
	h.dir.addIdentifier(id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "second@example.com", Verified: true})
	h.dir.addIdentifier(id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "first@example.com"})
	_, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.EmailCode(code))
	wantCode(t, err, localaccount.CodeInvalidCode)
}

// 用邮箱找回、新口令等于自己的用户名: 拒绝, 码还能用 (要先找到账号才知道, 所以在核对码之后、认领之前比)。
func TestRecovery_新口令与自己的用户名相同(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice.the.builder", "alice@example.com", strongPassword)
	code := h.startRecovery("alice@example.com")
	_, err := h.recover("alice@example.com", code, "alice.the.builder")
	if e := wantCode(t, err, localaccount.CodePasswordRejected); len(e.Problems) != 1 || e.Problems[0].Problem != localaccount.ProblemSameAsIdentifier {
		t.Fatalf("问题应是与标识相同: %+v", e.Problems)
	}
	step, err := h.recover("alice@example.com", code, "the owner's new passphrase")
	mustDone(t, step, err, id)
}

// 找回、策略是泄露了也放行: 提示交得出来。
func TestRecovery_泄露提示(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Password.Breach = &leakedPrefix{} })
	id := h.user("alice", "alice@example.com", strongPassword)
	step, err := h.recover("alice@example.com", h.startRecovery("alice@example.com"), "leaked but allowed passphrase")
	mustDone(t, step, err, id)
	if step.Advice == nil || !step.Advice.Breached || step.Advice.BreachCount != 9 || !step.Advice.Checked {
		t.Errorf("提示丢了: %+v", step.Advice)
	}
}

// 待用的码已过期时, 交错码的往返与「没有码」「有码」相同。
func TestLookups_码已过期时的往返次数(t *testing.T) {
	calls := &callCounter{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Codes = countedCodes{c.Codes, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
	})
	for _, name := range []string{"expired", "pending", "unused"} {
		h.user(name, name+"@example.com", strongPassword)
	}
	try := func(address string) int32 {
		calls.take()
		_, err := h.recover(address, "000000", strongPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
		return calls.take()
	}
	for i := range 200 { // 占位的那几份头一次用时另要写一行: 先都用过
		try("nobody-" + strings.Repeat("x", i) + "@example.com")
	}
	h.startRecovery("expired@example.com")
	h.clk.advance(h.a.Policy().Codes.TTL + time.Minute)
	h.startRecovery("pending@example.com")
	expired, pending, unused, missing := try("expired@example.com"), try("pending@example.com"), try("unused@example.com"), try("nobody@example.com")
	if expired != pending || expired != unused || expired != missing {
		t.Errorf("存储往返: 已过期 %d、有码 %d、没有码 %d、没有账号 %d", expired, pending, unused, missing)
	}
}

// 已有口令的账号发邀请: 码里记的也是重置 (不只是寄到哪里按重置)。
func TestSetup_已有口令的邀请码里记的是重置(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	fresh := h.dir.add("bob", "bob@example.com", true, "")
	for _, c := range []struct {
		id   account.UserID
		want string
	}{{id, "reset "}, {fresh, "invite "}} {
		if _, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(c.id), localaccount.SetupInvite, localaccount.SetupReturn)); err != nil {
			t.Fatal(err)
		}
		rec, _, found, err := h.codes.FindPendingCode(ctx, "setup_password", string(c.id))
		if err != nil || !found || !strings.HasPrefix(rec.Payload, c.want) {
			t.Errorf("%s 的码里应记着 %q (找到 = %v, %v)", c.id, c.want, found, err)
		}
	}
}

// 请求里给了收件人的语言就用它 (寄出的信, 与交回时给本人的通知)。
func TestSetup_收件人的语言(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.DefaultLocale = "en" })
	id := h.user("alice", "alice@example.com", strongPassword)
	for _, delivery := range []localaccount.SetupDelivery{localaccount.SetupSend, localaccount.SetupReturn} {
		req := setupRequest(string(id), localaccount.SetupReset, delivery)
		req.Locale = "ja"
		if _, err := h.a.Admin.IssueSetupCode(ctx, req); err != nil {
			t.Fatal(err)
		}
		h.wait()
		if got := h.box.last(t, "alice@example.com").Locale; got != "ja" {
			t.Errorf("%s: 用了 %s", delivery, got)
		}
	}
}
