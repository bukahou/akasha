package localaccount_test

import (
	"context"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// compliantOnly 只实现 IdentifierStore 本身 (不能按没验证的邮箱找人) 的应用。
type compliantOnly struct{ localaccount.IdentifierStore }

func emailOnly(c *localaccount.Config) {
	c.Policy.Identifiers = []localaccount.IdentifierKind{localaccount.IdentifierEmail}
	c.Policy.UsernameRequired = false
	c.Policy.Registration = localaccount.RegistrationAdminOnly
}

// 只用邮箱登录、管理员建号时邮箱没验证: 邀请发到这个地址, 本人凭「地址 + 码」设口令, 地址记成已验证, 之后用它登录。
func TestSetup_邀请发到没验证的邮箱(t *testing.T) {
	h := newHarness(t, emailOnly)
	ctx := context.Background()
	id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Email: "carol@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupSend}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("重置只发到已验证的地址: %v", err)
	}
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("交回给管理员的邀请: 码没经过这个地址, 设了口令也登录不了, 应拒绝: %v", err)
	}
	out, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupSend})
	if err != nil || out.To != "carol@example.com" || out.Identifier != "carol@example.com" {
		t.Fatalf("邀请发到没验证的邮箱: %+v (%v)", out, err)
	}
	code := h.box.last(t, "carol@example.com").Code
	step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: out.Identifier, Code: code, Password: strongPassword})
	mustDone(t, step, err, id)
	if ids := h.dir.identifiers(id); len(ids) != 1 || !ids[0].Verified {
		t.Fatalf("凭邀请设了口令之后邮箱应记成已验证: %+v", ids)
	}
	step, err = h.signIn("carol@example.com", strongPassword)
	mustDone(t, step, err, id)
}

// 按没验证的邮箱找到的人只认发到这个地址的邀请; 地址不唯一时拒绝; 应用不能按没验证的邮箱找人时不发这样的邀请。
func TestSetup_没验证的邮箱只认发到它的邀请(t *testing.T) {
	h := newHarness(t, emailOnly)
	ctx := context.Background()
	id := h.dir.add("", "dave@example.com", false, "")
	code, err := localaccount.IssueSetupCodeToForTest(ctx, h.a, id, localaccount.SetupInvite, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "dave@example.com", Code: code, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("不是发到这个地址的码 (交回给管理员的) 不认: %v", err)
	}
	reset, err := localaccount.IssueSetupCodeToForTest(ctx, h.a, id, localaccount.SetupReset, "dave@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "dave@example.com", Code: reset, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("发到这个地址的重置 (不是邀请) 也不认: %v", err)
	}
	invite, err := localaccount.IssueSetupCodeToForTest(ctx, h.a, id, localaccount.SetupInvite, "dave@example.com")
	if err != nil {
		t.Fatal(err)
	}
	step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "dave@example.com", Code: invite, Password: strongPassword})
	mustDone(t, step, err, id)

	// 两个账号用同一个没验证的地址 (邮箱列没有唯一约束)
	dup := newHarness(t, emailOnly)
	dup.dir.duplicateEmails = true
	first := dup.dir.add("", "erin@example.com", false, "")
	dup.dir.add("", "erin@example.com", false, "")
	out, err := dup.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: first, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupSend})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dup.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: out.Identifier, Code: dup.box.last(t, "erin@example.com").Code, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("地址不唯一时拒绝: %v", err)
	}

	plain := newHarness(t, emailOnly, func(c *localaccount.Config) { c.Identifiers = compliantOnly{c.Identifiers} })
	pid := plain.dir.add("", "frank@example.com", false, "")
	if _, err := plain.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: pid, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupSend}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("应用不能按没验证的邮箱找人: 这样的邀请凭码设不了口令, 应拒绝: %v", err)
	}
}

// 只用邮箱登录的应用: Bootstrap 建的管理员邮箱记为已验证 ⇒ 守约定的 IdentifierStore 找得到它, 第二次启动认得出。
func TestAdmin_只用邮箱时Bootstrap建的管理员找得到(t *testing.T) {
	h := newHarness(t, emailOnly)
	ctx := context.Background()
	req := localaccount.BootstrapAccount{Email: "admin@example.com", Password: strongPassword, SkipMustChange: true}
	first, err := h.a.Admin.Bootstrap(ctx, req)
	if err != nil {
		t.Fatalf("第一次启动: %v", err)
	}
	step, err := h.signIn("admin@example.com", strongPassword)
	mustDone(t, step, err, first.UserID)
	if second, err := h.a.Admin.Bootstrap(ctx, req); err != nil || second.UserID != first.UserID || second.Created {
		t.Fatalf("第二次启动没有认出已有的管理员 (%+v, %v)", second, err)
	}
}
