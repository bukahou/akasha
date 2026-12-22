package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 只当 OIDC 客户端、不配发信的应用的「管理员建号 + 管理员发起重置」整条链: 建号 (不带口令) → 发设定码 (交回给管理员)
// → 本人报登录名 + 码 + 新口令 → 直接登录; 之后用新口令照常登录。管理员知道的设定码只用一次。
func TestAdmin_建号到设定码到登录的整链(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Messages = nil
		c.Policy.Registration = localaccount.RegistrationAdminOnly
	})
	ctx := localaccount.WithActor(context.Background(), "admin-1")
	id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "Carol", Name: "Carol"})
	if err != nil {
		t.Fatal(err)
	}
	if ev, ok := h.ev.find(audit.AccountCreatedByAdmin); !ok || ev.UserID != id || ev.Actor != "admin-1" {
		t.Fatalf("account.created_by_admin: %+v", ev)
	}
	if rec := h.dir.password(id); rec.Hash != "" {
		t.Fatal("管理员建号不该带口令")
	}
	setup, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
	if err != nil || setup.Code == "" || setup.Identifier != "carol" || !setup.ExpiresAt.Equal(h.clk.now().Add(24*time.Hour)) {
		t.Fatalf("发设定码: %+v (%v)", setup, err)
	}
	if ev, ok := h.ev.find(audit.SetupCodeIssued); !ok || ev.Reason != "invite" || ev.Actor != "admin-1" {
		t.Fatalf("setup_code.issued: %+v", ev)
	}
	// 重发: 旧码作废
	again, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
	if err != nil {
		t.Fatal(err)
	}
	accept := func(code string) (*localaccount.Step, error) {
		return h.a.Registration.AcceptSetup(context.Background(), localaccount.SetupAcceptance{Identifier: setup.Identifier, Code: code, Password: strongPassword})
	}
	if _, err := accept(setup.Code); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("重发之后的旧码: %v", err)
	}
	step, err := accept(again.Code)
	mustDone(t, step, err, id)
	if _, err := accept(again.Code); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("设定码只能用一次: %v", err)
	}
	step, err = h.signIn("carol", strongPassword)
	mustDone(t, step, err, id)
}

func TestAdmin_CreateAccount(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationAdminOnly })
	ctx := context.Background()
	h.user("alice", "alice@example.com", strongPassword)
	cases := []struct {
		req  localaccount.AdminCreate
		want localaccount.Code
	}{
		{localaccount.AdminCreate{Username: "alice"}, localaccount.CodeUsernameTaken},
		{localaccount.AdminCreate{Email: "x@example.com"}, localaccount.CodeInvalidUsername},
		{localaccount.AdminCreate{Username: "a@b"}, localaccount.CodeInvalidUsername},
		{localaccount.AdminCreate{Username: "dave", Email: "bad"}, localaccount.CodeInvalidEmail},
	}
	for _, c := range cases {
		if _, err := h.a.Admin.CreateAccount(ctx, c.req); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v, 期望 %s", c.req, err, c.want)
		}
	}
	id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "dave", Email: "Dave@Example.COM", EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	if addr, verified := h.emailOf(id); addr != "Dave@example.com" || !verified {
		t.Fatalf("邮箱: %s %v", addr, verified)
	}
	closed := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationClosed })
	if _, err := closed.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "erin"}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("注册方式 closed: %v", err)
	}
}

func TestAdmin_IssueSetupCode_发信与立即作废(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	h.session(id, "one")
	h.session(id, "two")
	// 发信: 同步投递到已验证的邮箱
	out, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupSend})
	if err != nil || out.Code != "" || out.To != "alice@example.com" {
		t.Fatalf("发信: %+v (%v)", out, err)
	}
	m := h.box.last(t, "alice@example.com")
	if m.Purpose != messages.PurposeSetupPassword || m.Code == "" || m.ValidFor != 24*time.Hour {
		t.Fatalf("设定码的信: %+v", m)
	}
	// 旧口令在码被用掉之前仍有效
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	// 立即作废: 旧口令去掉、会话吊销、纪元推进; 重置且交回时通知本人
	out, err = h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
	if err != nil || out.RevokedSessions != 2 {
		t.Fatalf("立即作废: %+v (%v)", out, err)
	}
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("立即作废之后旧口令还能用: %v", err)
	}
	if _, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); !ok {
		t.Fatal("没推进纪元")
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeSetupIssued {
		t.Fatalf("重置且交回时通知本人: %+v", m)
	}
	step, err = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: out.Identifier, Code: out.Code, Password: "a brand new passphrase"})
	mustDone(t, step, err, id)

	// 没有已验证的邮箱 (重置只发到已验证的地址)、没配发信、投递失败
	noMail := h.dir.add("bob", "bob@example.com", false, "")
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: noMail, Reason: localaccount.SetupReset, Delivery: localaccount.SetupSend}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("没有已验证的邮箱: %v", err)
	}
	h.wait() // 上面设完口令的通知还在请求之外投递
	h.box.fail = true
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupSend}); !errors.Is(err, localaccount.CodeDeliveryFailed) {
		t.Fatalf("投递失败: %v", err)
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Messages = nil })
	nid := none.user("alice", "alice@example.com", strongPassword)
	if _, err := none.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: nid, Reason: localaccount.SetupReset, Delivery: localaccount.SetupSend}); !errors.Is(err, localaccount.CodeDeliveryUnavailable) {
		t.Fatalf("没配发信: %v", err)
	}
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: "nobody", Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn}); !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("不存在的用户: %v", err)
	}
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: "other", Delivery: localaccount.SetupReturn}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("不认识的原因: %v", err)
	}
}

func TestAdmin_Bootstrap(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationClosed })
	ctx := context.Background()
	if _, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: "password1"}); !errors.Is(err, localaccount.CodePasswordRejected) {
		t.Fatalf("常用口令: %v", err)
	}
	first, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword})
	if err != nil || !first.Created || first.UserID == "" || !h.ev.has(audit.AccountBootstrapped) {
		t.Fatalf("建第一个管理员: %+v (%v)", first, err)
	}
	again, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: "something else entirely"})
	if err != nil || again.UserID != first.UserID || again.Created {
		t.Fatalf("已存在就什么都不做: %+v %v", again, err)
	}
	step, err := h.signIn("root", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction || step.Actions[0] != localaccount.ActionChangePassword {
		t.Fatalf("首次登录必须改口令: %+v (%v)", step, err)
	}
	noFlows := newHarness(t, func(c *localaccount.Config) { c.Flows = nil })
	if _, err := noFlows.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("要求首次改口令却没配 Flows: %v", err)
	}
	skip, err := noFlows.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword, SkipMustChange: true})
	if err != nil {
		t.Fatal(err)
	}
	step, err = noFlows.signIn("root", strongPassword)
	mustDone(t, step, err, skip.UserID)
	// 名字已被普通用户占用: 交回的是他, 标明不是这一次建的 (应用不能据此授予管理员)
	taken := newHarness(t)
	alice := taken.user("alice", "alice@example.com", strongPassword)
	if out, err := taken.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "alice", Password: "something else entirely"}); err != nil || out.Created || out.UserID != alice {
		t.Fatalf("同名的普通用户: %+v (%v)", out, err)
	}
	// 建好了号、口令没写进去: 报错, 同时交回编号 (管理员凭它发设定码)
	half := newHarness(t, func(c *localaccount.Config) { c.Passwords = brokenSaves{c.Passwords} })
	if out, err := half.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword}); err == nil || !out.Created || !half.dir.exists(out.UserID) {
		t.Fatalf("口令没写进去: %+v (%v)", out, err)
	}
}

// brokenSaves 写口令时存储故障。
type brokenSaves struct{ localaccount.PasswordStore }

func (brokenSaves) SavePassword(context.Context, account.UserID, string, localaccount.PasswordRecord) (bool, error) {
	return false, errStoreDown
}

func TestAdmin_踢人与登出所有人(t *testing.T) {
	h := newHarness(t)
	ctx := localaccount.WithActor(context.Background(), "admin-1")
	id := h.user("alice", "alice@example.com", strongPassword)
	bob := h.user("bob", "bob@example.com", strongPassword)
	h.session(id, "one")
	h.session(id, "two")
	h.session(bob, "three")
	n, err := h.a.Admin.RevokeSessions(ctx, id, "banned")
	if err != nil || n != 2 {
		t.Fatalf("踢人: %d (%v)", n, err)
	}
	if ev, ok := h.ev.find(audit.SessionRevoked); !ok || ev.Reason != "banned" || ev.Count != 2 || ev.Actor != "admin-1" {
		t.Fatalf("session.revoked: %+v", ev)
	}
	checker := h.a.RevocationChecker()
	at := h.clk.now()
	if !checker.IsRevoked(ctx, id, at) || checker.IsRevoked(ctx, bob, at) {
		t.Fatal("踢人: 同一秒签的令牌失效、别人不受影响")
	}
	if _, err := h.a.Admin.RevokeEveryone(ctx, "key-rotation"); err != nil {
		t.Fatal(err)
	}
	if !checker.IsRevoked(ctx, bob, at) {
		t.Fatal("登出所有人之后 bob 的令牌还有效")
	}
	if ev, ok := h.ev.find(audit.SessionsRevokedEveryone); !ok || ev.Reason != "key-rotation" || ev.Actor != "admin-1" {
		t.Fatalf("sessions.revoked_everyone: %+v", ev)
	}
	bare := newHarness(t, func(c *localaccount.Config) { c.Epochs, c.Revoker = nil, nil })
	if _, err := bare.a.Admin.RevokeSessions(ctx, id, "x"); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("什么都没配: %v", err)
	}
	if _, err := bare.a.Admin.RevokeEveryone(ctx, "x"); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("没配纪元: %v", err)
	}
}

// 锁定 ≠ 封禁: 解锁只清账号维度的计数 (这个账号的每个标识与交来的原文)。
func TestAdmin_Unlock(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	for i := range 10 {
		h.source = fmt.Sprintf("203.0.113.%d", 10+i) // 来源各不相同: 只让账号维度到阈值
		if _, err := h.signIn("alice@example.com", "wrong password!"); err == nil {
			t.Fatal("错的口令登进去了")
		}
	}
	if _, err := h.signIn("alice@example.com", strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("应已锁定: %v", err)
	}
	if err := h.a.Admin.Unlock(localaccount.WithActor(ctx, "admin-1"), localaccount.Identifier{Kind: localaccount.IdentifierUsername, Value: "alice"}); err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("alice@example.com", strongPassword)
	mustDone(t, step, err, id)
	if ev, ok := h.ev.find(audit.AccountUnlocked); !ok || ev.UserID != id || ev.Actor != "admin-1" {
		t.Fatalf("account.unlocked: %+v", ev)
	}
	if err := h.a.Admin.Unlock(ctx, localaccount.Identifier{Kind: localaccount.IdentifierUsername}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("没有登录名: %v", err)
	}
}

// 存量的用户表按字节比较、里面的管理员带大写: 启动参数照原样写时认得出它已经存在, 不再另建一个小写的。
func TestAdmin_Bootstrap_存量的大写用户名(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	legacy := h.user("Admin", "", strongPassword)
	for _, written := range []string{"Admin", "Admin"} { // 每次启动都调一次
		out, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: written, Password: strongPassword})
		if err != nil || out.Created || out.UserID != legacy {
			t.Errorf("%s: %+v, %v", written, out, err)
		}
	}
	// 对照: 都没有时照旧按规范写法建, 下次启动用哪种写法都认得
	first, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "Root", Password: strongPassword})
	if err != nil || !first.Created || h.dir.user(first.UserID).Username != "root" {
		t.Fatalf("%+v, %v", first, err)
	}
	for _, written := range []string{"Root", "root", "ROOT"} {
		if out, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: written, Password: strongPassword}); err != nil || out.Created || out.UserID != first.UserID {
			t.Errorf("%s: %+v, %v", written, out, err)
		}
	}
}
