package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func setupRequest(id string, reason localaccount.SetupReason, delivery localaccount.SetupDelivery) localaccount.SetupRequest {
	return localaccount.SetupRequest{UserID: accountID(id), Reason: reason, Delivery: delivery}
}

// 只用用户名登录时, 收件人从信里看得到该报哪个登录名 (报收件地址会被拒), 三种语言都是。
func TestSetup_信里写着登录名(t *testing.T) {
	ctx := context.Background()
	for _, locale := range []string{"zh-CN", "ja", "en"} {
		for _, reason := range []localaccount.SetupReason{localaccount.SetupInvite, localaccount.SetupReset} {
			h := newHarness(t, func(c *localaccount.Config) {
				c.Policy.Identifiers = []localaccount.IdentifierKind{localaccount.IdentifierUsername}
				c.DefaultLocale = locale
			})
			id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "dave-login", Email: "mail@example.com", EmailVerified: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), reason, localaccount.SetupSend)); err != nil {
				t.Fatal(err)
			}
			m := h.box.last(t, "mail@example.com")
			if m.Locale != locale || !strings.Contains(m.Text, "dave-login") || !strings.Contains(m.Text, m.Code) {
				t.Errorf("%s %s: 信里没有登录名: (%s)\n%s", locale, reason, m.Locale, m.Text)
			}
		}
	}
}

// 已有口令的账号发邀请按重置处理: 只寄已验证的邮箱 (寄到没验证的地址, 拿到它的人就能换掉本人的口令), 交回时照样通知本人。
func TestSetup_已有口令的账号发邀请按重置(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	hash, err := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	unverified := h.dir.add("carol", "typo@example.net", false, hash)
	_, err = h.a.Admin.IssueSetupCode(ctx, setupRequest(string(unverified), localaccount.SetupInvite, localaccount.SetupSend))
	wantCode(t, err, localaccount.CodeMethodNotAllowed)
	h.wait()
	if n := len(h.box.all()); n != 0 {
		t.Fatalf("寄到了没验证过的地址: %d 封", n)
	}
	verified := h.user("alice", "alice@example.com", strongPassword)
	out, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(verified), localaccount.SetupInvite, localaccount.SetupReturn))
	if err != nil {
		t.Fatal(err)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeSetupIssued {
		t.Errorf("交回给管理员时应通知本人: %+v", m)
	}
	step, err := h.acceptSetup(out, "the owner's new passphrase")
	mustDone(t, step, err, verified)
	// 对照: 还没有口令的, 邀请照旧寄得到没验证过的邮箱
	fresh := h.dir.add("dan", "dan@example.net", false, "")
	if out, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(fresh), localaccount.SetupInvite, localaccount.SetupSend)); err != nil || out.To != "dan@example.net" {
		t.Errorf("还没有口令的: %+v, %v", out, err)
	}
}

// 管理员发起的信不用管理员那次请求的语言: 请求里没给收件人的语言时用默认的。
func TestAdmin_发起的信不用管理员的语言(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) {
		c.DefaultLocale = "en"
		c.Locale = func(context.Context) string { return "zh-CN" }
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	last := func() string { h.wait(); return h.box.last(t, "alice@example.com").Locale }
	for name, run := range map[string]func() error{
		"寄设定码": func() error {
			_, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), localaccount.SetupReset, localaccount.SetupSend))
			return err
		},
		"交回设定码时的通知": func() error {
			_, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), localaccount.SetupReset, localaccount.SetupReturn))
			return err
		},
	} {
		if err := run(); err != nil {
			t.Fatal(err)
		}
		if got := last(); got != "en" {
			t.Errorf("%s: 用了 %s", name, got)
		}
	}
	// 本人自己发起的照旧用请求的语言
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "zh-CN" {
		t.Errorf("本人申请找回: 用了 %s", got)
	}
	if _, err := h.a.Admin.DeleteAccount(ctx, id, localaccount.DeleteHooks{}); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "en" {
		t.Errorf("管理员删人的通知: 用了 %s", got)
	}
}
