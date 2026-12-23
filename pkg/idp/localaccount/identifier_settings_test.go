package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func (h *harness) emailOf(id account.UserID) (string, bool) {
	for _, info := range h.dir.identifiers(id) {
		if info.Kind == localaccount.IdentifierEmail {
			return info.Value, info.Verified
		}
	}
	return "", false
}

// 随迁 (gokit verification_test 的改邮箱全流程、reissue_window_test 的改邮箱一条): 发码不改库; 确认后新地址记为已验证、
// 旧地址收到通知 (带新地址)、其它会话吊销而当前设备留下、纪元推到下一秒起点 (同一秒签给别的设备的令牌失效)。
func TestEmailChange_全流程(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "old@example.com", strongPassword)
	current := h.session(id, "here")
	h.session(id, "elsewhere")
	h.clk.advance(300 * time.Millisecond)

	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), " new@EXAMPLE.org "); err != nil {
		t.Fatal(err)
	}
	if addr, _ := h.emailOf(id); addr != "old@example.com" {
		t.Fatalf("发码阶段就改了库: %s", addr)
	}
	code := h.codeFor("new@example.org")
	if m := h.box.last(t, "new@example.org"); m.Purpose != messages.PurposeChangeEmail {
		t.Fatalf("码的用途: %+v", m)
	}
	at := h.clk.now()
	out, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: code, KeepSession: current.ID})
	if err != nil {
		t.Fatal(err)
	}
	if addr, verified := h.emailOf(id); addr != "new@example.org" || !verified {
		t.Fatalf("确认后: %s %v", addr, verified)
	}
	if out.OldAddress != "old@example.com" || out.NewAddress != "new@example.org" || out.RevokedSessions != 1 {
		t.Fatalf("结果: %+v", out)
	}
	list, _ := h.sessions.ListUserSessions(ctx, id)
	if len(list) != 1 || list[0].ID != current.ID {
		t.Fatalf("应只留下当前设备: %+v", list)
	}
	epoch, ok, _ := h.epochs.LoadEpoch(ctx, string(id))
	if !ok || !epoch.Equal(at.Truncate(time.Second).Add(time.Second)) || !epoch.Equal(out.ReissueAt) {
		t.Fatalf("纪元 %v, 重签时刻 %v", epoch, out.ReissueAt)
	}
	h.wait()
	if m := h.box.last(t, "old@example.com"); m.Notice != messages.NoticeEmailChanged || m.NewAddress != "new@example.org" {
		t.Fatalf("旧地址的通知: %+v", m)
	}
	if ev, ok := h.ev.find(audit.EmailChanged); !ok || ev.UserID != id || ev.Count != 1 {
		t.Fatalf("email.changed: %+v", ev)
	}
	// 码一次性
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: code}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("同一个码再用一次: %v", err)
	}
	// 新地址能用来登录, 旧的不能
	step, err := h.signIn("new@example.org", strongPassword)
	mustDone(t, step, err, id)
	if _, err := h.signIn("old@example.com", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("旧地址还能登录: %v", err)
	}
}

func TestEmailChange_凭证与码(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "old@example.com", strongPassword)
	stale := h.proof(id)
	h.clk.advance(11 * time.Minute)
	if err := h.a.Identifiers.StartEmailChange(ctx, stale, "new@example.org"); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("凭证不够新: %v", err)
	}
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "not-an-address"); !errors.Is(err, localaccount.CodeInvalidEmail) {
		t.Fatalf("地址不合法: %v", err)
	}
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "old@example.com"); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("与现在的相同: %v", err)
	}
	h.dir.setEnabled(id, false)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"); !errors.Is(err, localaccount.CodeAccountDisabled) {
		t.Fatalf("停用的账号: %v", err)
	}
	h.dir.setEnabled(id, true)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("new@example.org")
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: "000000"}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码不对: %v", err)
	}
	// 别人的码换不了我的邮箱 (码的主体是用户编号)
	bob := h.user("bob", "bob@example.com", strongPassword)
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: bob, Code: code}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("拿 alice 的码改 bob 的邮箱: %v", err)
	}
	// 发信不可用: 在任何查找之前就说
	h.box.down = true
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "other@example.org"); !errors.Is(err, localaccount.CodeDeliveryUnavailable) {
		t.Fatalf("发信不可用: %v", err)
	}
}

// 新地址已属别的账号: 发码照常 (不泄露), 到确认那一步 (已证明是这个地址的主人) 才报 email_taken, 什么都没改。
func TestEmailChange_新地址已属别人(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "old@example.com", strongPassword)
	h.user("bob", "bob@example.com", strongPassword)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "bob@example.com"); err != nil {
		t.Fatalf("发码阶段不该透露地址已被占用: %v", err)
	}
	code := h.codeFor("bob@example.com")
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: code}); !errors.Is(err, localaccount.CodeEmailTaken) {
		t.Fatalf("确认时: %v", err)
	}
	if addr, _ := h.emailOf(id); addr != "old@example.com" {
		t.Fatalf("被拒时改了库: %s", addr)
	}
	if _, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); ok {
		t.Fatal("被拒时推进了纪元")
	}
	// 邮箱列没有唯一约束的表: 库自己先查, 照样拒绝
	h.dir.duplicateEmails = true
	h.clk.advance(61 * time.Second) // 同一地址发码的间隔
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: h.codeFor("bob@example.com")}); !errors.Is(err, localaccount.CodeEmailTaken) {
		t.Fatalf("没有唯一约束的表: %v", err)
	}
}

func TestEmailChange_没有邮箱的账号加一个(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "", strongPassword)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	out, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: h.codeFor("alice@example.com")})
	if err != nil || out.OldAddress != "" {
		t.Fatalf("%+v, %v", out, err)
	}
	h.wait()
	if n := len(h.box.all()); n != 1 {
		t.Fatalf("原来没有地址: 只该有那封码, 共 %d 封", n)
	}
	if addr, verified := h.emailOf(id); addr != "alice@example.com" || !verified {
		t.Fatalf("%s %v", addr, verified)
	}
}

// 旧地址确认 (可选, 默认关): 开了之后两个码都要对; 旧地址的码要发往此刻的已验证邮箱。
func TestEmailChange_旧地址确认(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.ConfirmOldEmail = true })
	ctx := context.Background()
	id := h.user("alice", "old@example.com", strongPassword)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"); err != nil {
		t.Fatal(err)
	}
	newCode := h.codeFor("new@example.org")
	oldMsg := h.box.last(t, "old@example.com")
	if oldMsg.Purpose != messages.PurposeConfirmEmailChange || oldMsg.Code == "" {
		t.Fatalf("旧地址应收到确认码: %+v", oldMsg)
	}
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: newCode}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("没交旧地址的码: %v", err)
	}
	if _, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: newCode, OldAddressCode: oldMsg.Code}); err != nil {
		t.Fatal(err)
	}
	if addr, _ := h.emailOf(id); addr != "new@example.org" {
		t.Fatalf("%s", addr)
	}
	// 默认关: 旧地址只收通知, 不收码
	off := newHarness(t)
	oid := off.user("alice", "old@example.com", strongPassword)
	if err := off.a.Identifiers.StartEmailChange(ctx, off.proof(oid), "new@example.org"); err != nil {
		t.Fatal(err)
	}
	off.wait()
	for _, m := range off.box.all() {
		if m.To == "old@example.com" {
			t.Fatalf("默认不该给旧地址发码: %+v", m)
		}
	}
}

func TestChangeUsername(t *testing.T) {
	var vetoed string
	h := newHarness(t, func(c *localaccount.Config) {
		c.Hooks.BeforeUsernameChange = func(_ context.Context, _ account.UserID, name string) error {
			if name == "admin" {
				vetoed = name
				return errors.New("保留的用户名")
			}
			return nil
		}
	})
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	h.user("bob", "bob@example.com", strongPassword)
	cases := map[string]localaccount.Code{
		"bob":    localaccount.CodeUsernameTaken,
		"a@b":    localaccount.CodeInvalidUsername,
		"ab":     localaccount.CodeInvalidUsername,
		"has sp": localaccount.CodeInvalidUsername,
	}
	for name, want := range cases {
		if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), name); !errors.Is(err, want) {
			t.Errorf("%q: %v, 期望 %s", name, err, want)
		}
	}
	if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), "admin"); err == nil || vetoed != "admin" || localaccount.CodeOf(err) != "" {
		t.Fatalf("钩子否决的错误应原样交还: %v", err)
	}
	stale := h.proof(id)
	stale.At = stale.At.Add(-time.Hour)
	if err := h.a.Identifiers.ChangeUsername(ctx, stale, "alice2"); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("凭证不够新: %v", err)
	}
	h.ev.reset()
	if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), "alice"); err != nil || h.ev.has(audit.UsernameChanged) {
		t.Fatalf("与现在的相同时什么都不做: %v", err)
	}
	if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), "  Alice_2 "); err != nil {
		t.Fatal(err)
	}
	if u := h.dir.user(id); u.Username != "alice_2" || !h.ev.has(audit.UsernameChanged) {
		t.Fatalf("规范化后写入并发事件: %q", u.Username)
	}
	step, err := h.signIn("alice_2", strongPassword)
	mustDone(t, step, err, id)
}

func TestUpdateProfile(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	str := func(s string) *string { return &s }
	bad := []localaccount.ProfileUpdate{
		{AvatarURL: str("javascript:alert(1)")},
		{AvatarURL: str("/relative.png")},
		{AvatarURL: str("https://user:pw@img.example.com/a.png")},
		{Name: str(strings.Repeat("名", 129))},
		{Name: str("a\nb")},
	}
	for _, p := range bad {
		if err := h.a.Identifiers.UpdateProfile(ctx, id, p); !errors.Is(err, localaccount.CodeInvalidRequest) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	if err := h.a.Identifiers.UpdateProfile(ctx, id, localaccount.ProfileUpdate{Name: str("Alice"), AvatarURL: str("https://img.example.com/a.png")}); err != nil {
		t.Fatal(err)
	}
	if u := h.dir.user(id); u.Name != "Alice" || u.AvatarURL != "https://img.example.com/a.png" || !h.ev.has(audit.ProfileUpdated) {
		t.Fatalf("%+v", u)
	}
	if err := h.a.Identifiers.UpdateProfile(ctx, "nobody", localaccount.ProfileUpdate{Name: str("x")}); !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("不存在的用户: %v", err)
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Profiles = nil })
	if err := none.a.Identifiers.UpdateProfile(ctx, id, localaccount.ProfileUpdate{}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("没配 Profiles: %v", err)
	}
}

// 刚用邮箱码做完近期认证就改邮箱 (要旧地址确认): 不被自己上一步的冷却挡住; 两种码不能互相顶替。
func TestEmailChange_近期认证之后马上改(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.ConfirmOldEmail = true })
	id := h.user("alice", "old@example.com", strongPassword)
	begin, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.StepUp.SendEmailCode(ctx, begin.Flow); err != nil {
		t.Fatal(err)
	}
	stepUpCode := h.codeFor("old@example.com")
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"); err != nil {
		t.Fatalf("近期认证之后马上改邮箱: %v", err)
	}
	newCode, oldCode := h.codeFor("new@example.org"), h.codeFor("old@example.com")
	confirm := func(old string) error {
		_, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: newCode, OldAddressCode: old})
		return err
	}
	wantCode(t, confirm(stepUpCode), localaccount.CodeInvalidCode)
	if _, err := h.a.StepUp.WithEmailCode(ctx, localaccount.EmailCodeStepUp{Flow: begin.Flow, Code: oldCode}); localaccount.CodeOf(err) != localaccount.CodeInvalidCode {
		t.Errorf("改邮箱的旧地址确认码过了近期认证: %v", err)
	}
	if err := confirm(oldCode); err != nil {
		t.Fatal(err)
	}
}

// 旧地址的名额用完了: 不扣新地址的。
func TestEmailChange_先查旧地址的限量(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.ConfirmOldEmail = true })
	id := h.user("alice", "old@example.com", strongPassword)
	if err := h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "first@example.org"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "second@example.org"), localaccount.CodeThrottled)
	h.wait()
	for _, key := range []string{"send:" + string(messages.PurposeChangeEmail) + ":second@example.org", "send:day:second@example.org"} {
		if st, err := h.counters.PeekCounter(ctx, localaccount.CounterSendAddress, key); err != nil || st.Count != 0 {
			t.Errorf("新地址的名额被扣了: %s = %+v, %v", key, st, err)
		}
	}
	if st, _ := h.counters.PeekCounter(ctx, localaccount.CounterSendAddress, "send:"+string(messages.PurposeChangeEmail)+":first@example.org"); st.Count != 1 {
		t.Fatalf("对照: 键的写法变了, 上面没有测到 (%+v)", st)
	}
}
