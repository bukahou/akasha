package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func TestRegistration_全流程(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "Alice", Email: "alice@Example.COM"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	m := h.box.last(t, "alice@example.com")
	if m.Purpose != messages.PurposeRegister || m.ValidFor != 10*time.Minute || !strings.Contains(m.Text, code) {
		t.Fatalf("注册码的信: %+v", m)
	}
	_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "Alice", Email: "alice@example.com", Code: code, Password: "password"})
	if e := wantCode(t, err, localaccount.CodePasswordRejected); e.Problems[0].Problem != localaccount.ProblemCommon {
		t.Fatalf("常用口令应被拒: %+v", e.Problems)
	}
	if _, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "Alice", Email: "alice@example.com", Code: "000000", Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码不对: %v", err)
	}
	reg, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "Alice", Email: "alice@example.com", Code: code, Password: strongPassword, Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	mustDone(t, reg.Step, nil, reg.UserID)
	if reg.Step.Advice == nil || reg.Step.Advice.Checked || reg.Step.Advice.Breached {
		t.Fatalf("没启用泄露检查: Advice 应在且 Checked 为 false: %+v", reg.Step.Advice)
	}
	row := h.dir.rows[reg.UserID]
	if row.user.Username != "alice" || row.user.Email != "alice@example.com" || !row.user.EmailVerified || len(row.user.InternalID) != 64 {
		t.Fatalf("建号的内容 (用户名规范化、域名小写、邮箱已验证、内部编号 32 字节): %+v", row.user)
	}
	if !strings.HasPrefix(h.dir.password(reg.UserID).Hash, "$argon2id$") {
		t.Fatal("口令应以 argon2id 存")
	}
	if !h.ev.has(audit.AccountRegistered) {
		t.Fatal("应发 account.registered")
	}
	if _, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "bob", Email: "alice@example.com", Code: code, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码只能用一次: %v", err)
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, reg.UserID)
}

// 用户名已占: 明确拒绝 (用户名本来就公开)。邮箱已占: 照常成功, 改为通知那个邮箱的主人。
func TestRegistration_已占的用户名与邮箱(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.user("alice", "alice@example.com", strongPassword)
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "alice", Email: "new@example.com"}); !errors.Is(err, localaccount.CodeUsernameTaken) {
		t.Fatalf("用户名已占: %v", err)
	}
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "mallory", Email: "alice@example.com"}); err != nil {
		t.Fatalf("邮箱已占也照常成功: %v", err)
	}
	h.wait()
	m := h.box.last(t, "alice@example.com")
	if m.Notice != messages.NoticeExistingAccount || m.Code != "" {
		t.Fatalf("应给主人发「有人用你的邮箱注册」, 不带码: %+v", m)
	}
}

// 准入在一切之前: 被拒的请求不碰存储 (也就读不出「用户名已存在」)。
func TestRegistration_准入在一切之前(t *testing.T) {
	adm, err := localaccount.AdmitEmailDomains("example.org")
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *localaccount.Config) { c.Admission = adm })
	h.user("alice", "alice@example.com", strongPassword)
	finds := h.dir.finds
	_, err = h.a.Registration.Complete(context.Background(), localaccount.Registration{Username: "alice", Email: "x@example.com", Code: "123456", Password: strongPassword})
	if !errors.Is(err, localaccount.CodeAdmissionDenied) || h.dir.finds != finds {
		t.Fatalf("准入拒绝应在一切之前: %v (查了 %d 次)", err, h.dir.finds-finds)
	}
}

func TestRegistration_形状与开关(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for name, req := range map[string]localaccount.RegistrationStart{
		"邮箱没有 @":    {Username: "bob", Email: "bob.example.com"},
		"用户名含 @":    {Username: "bob@x", Email: "bob@example.com"},
		"用户名太短":     {Username: "b", Email: "bob@example.com"},
		"用户名必填":     {Email: "bob@example.com"},
		"用户名含不许的字符": {Username: "bob!", Email: "bob@example.com"},
	} {
		err := h.a.Registration.Start(ctx, req)
		if !errors.Is(err, localaccount.CodeInvalidEmail) && !errors.Is(err, localaccount.CodeInvalidUsername) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// 全角与大写按 PRECIS 规范化
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "ＢＯＢ", Email: "bob@example.com"}); err != nil {
		t.Fatalf("全角用户名应规范化后接受: %v", err)
	}
	closed := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationAdminOnly })
	if err := closed.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("没开放自助注册: %v", err)
	}
	if _, err := closed.a.Registration.Complete(ctx, localaccount.Registration{Username: "bob", Email: "bob@example.com"}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("没开放自助注册: %v", err)
	}
}

// 发信没配或此刻不可用: 在任何账号查找之前就说出来 (全站状态, 与账号无关)。
func TestRegistration_发信不可用时先说(t *testing.T) {
	h := newHarness(t)
	h.box.down = true
	if err := h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); !errors.Is(err, localaccount.CodeDeliveryUnavailable) {
		t.Fatalf("发信不可用: %v", err)
	}
	if h.dir.finds != 0 {
		t.Fatal("在任何查找之前就该返回")
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Messages = nil })
	if err := none.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); !errors.Is(err, localaccount.CodeDeliveryUnavailable) {
		t.Fatalf("没配发信: %v", err)
	}
}

// 异步投递失败: 请求照样成功, 失败只发事件 (库不重试)。
func TestRegistration_投递失败只发事件(t *testing.T) {
	h := newHarness(t)
	h.box.fail = true
	if err := h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); err != nil {
		t.Fatalf("投递在请求之外, 请求照样成功: %v", err)
	}
	h.wait()
	if ev, ok := h.ev.find(audit.VerificationSendFailed); !ok || ev.Reason != "register" || ev.Detail == "" {
		t.Fatalf("应发 verification.send_failed: %+v", ev)
	}
}

type panicSender struct{}

func (panicSender) SendMessage(context.Context, messages.Message) error { panic("投递方的缺陷") }

func TestRegistration_投递方panic不带倒进程(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Messages = panicSender{} })
	if err := h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	if !h.ev.has(audit.VerificationSendFailed) {
		t.Fatal("panic 应变成投递失败的事件")
	}
}

func TestRegistration_发码限量(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"})
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionAddress || e.RetryAfter != time.Minute {
		t.Fatalf("60 秒冷却期内: %+v", e)
	}
	if !h.ev.has(audit.VerificationThrottled) {
		t.Fatal("应发 verification.throttled")
	}
}

// 管理员发起的设定码 (邀请、重置): 本人凭登录名 + 码设口令, 设完可以直接登录; 原来的口令与会话失效。
func TestAcceptSetup(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationClosed })
	ctx := context.Background()
	invited := h.dir.add("bob", "bob@example.com", true, "")
	code, err := localaccount.IssueSetupCodeForTest(ctx, h.a, invited)
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]localaccount.SetupAcceptance{
		"码不对":    {Identifier: "bob", Code: "AAAAAAAAAAAAAAAAAAAAAAAAAA", Password: strongPassword},
		"登录名不存在": {Identifier: "nobody", Code: code, Password: strongPassword},
		"别人的登录名": {Identifier: "carol", Code: code, Password: strongPassword},
	} {
		if name == "别人的登录名" {
			h.dir.add("carol", "", false, "")
		}
		if _, err := h.a.Registration.AcceptSetup(ctx, req); !errors.Is(err, localaccount.CodeInvalidCode) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "bob", Code: code, Password: "bob"}); !errors.Is(err, localaccount.CodePasswordRejected) {
		t.Fatalf("口令策略照样过: %v", err)
	}
	// 转抄时带上的空格、连字符与小写都认
	typed := strings.ToLower(code[:13]) + "-" + code[13:]
	step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "bob", Code: typed, Password: strongPassword})
	mustDone(t, step, err, invited)
	if !h.ev.has(audit.SetupCodeAccepted) || !h.ev.has(audit.PasswordInitialized) {
		t.Fatalf("事件: %v", h.ev.kinds())
	}
	h.wait()
	if m := h.box.last(t, "bob@example.com"); m.Notice != messages.NoticePasswordSet {
		t.Fatalf("没有口令的账号设了口令: %+v", m)
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "bob", Code: code, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("设定码只能用一次: %v", err)
	}

	// 发起重置: 旧口令在码用掉之前仍有效, 用掉之后失效, 会话被踢
	alice := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.sessions.CreateSession(ctx, localaccount.SessionRecord{UserID: alice, ExpiresAt: h.clk.now().Add(time.Hour)}, []byte("s1")); err != nil {
		t.Fatal(err)
	}
	reset, _ := localaccount.IssueSetupCodeForTest(ctx, h.a, alice)
	if step, err := h.signIn("alice", strongPassword); err != nil || step.State != localaccount.StepDone {
		t.Fatalf("码用掉之前旧口令仍有效: %v", err)
	}
	step, err = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice@example.com", Code: reset, Password: "a brand new passphrase"})
	mustDone(t, step, err, alice)
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatal("旧口令应失效")
	}
	if list, _ := h.sessions.ListUserSessions(ctx, alice); len(list) != 0 {
		t.Fatal("会话应被踢掉")
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticePasswordChanged {
		t.Fatalf("有口令的账号被重设: %+v", m)
	}
}

// 只用邮箱登录的应用: 用户名可空, 注册时登录名就是邮箱 (已占时走「邮箱已占」那条路)。
func TestRegistration_只用邮箱登录(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Identifiers, c.Policy.UsernameRequired = []localaccount.IdentifierKind{localaccount.IdentifierEmail}, false
	})
	ctx := context.Background()
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Email: "dana@example.com"}); err != nil {
		t.Fatal(err)
	}
	reg, err := h.a.Registration.Complete(ctx, localaccount.Registration{Email: "dana@example.com", Code: h.codeFor("dana@example.com"), Password: strongPassword})
	if err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("dana@example.com", strongPassword)
	mustDone(t, step, err, reg.UserID)
	if _, err := h.signIn("dana", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("只用邮箱时, 不带 @ 的名字也按邮箱找 (找不到): %v", err)
	}
}
