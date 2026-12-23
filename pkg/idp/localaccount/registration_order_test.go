package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 发信限量按小写的地址计: 换大小写不是换了一个地址。
func TestSend_换大小写是同一个地址(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.UsernameRequired = false })
	if err := h.register("", "victim@example.com"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"Victim@example.com", "VICTIM@example.com", "victim@EXAMPLE.com"} {
		wantCode(t, h.register("", address), localaccount.CodeThrottled)
		err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: address})
		if address == "Victim@example.com" && err != nil {
			t.Fatalf("别的用途另计: %v", err)
		}
		if address != "Victim@example.com" {
			wantCode(t, err, localaccount.CodeThrottled)
		}
	}
}

// 用户名撞了: 一封信都没发, 换一个名字立刻就能再来, 不受发信的冷却与次数限制。
func TestRegistration_用户名已占不扣发信名额(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "alice@example.com", strongPassword)
	for range h.a.Policy().Send.PerAddress.Limit + 1 {
		wantCode(t, h.register("alice", "new@example.com"), localaccount.CodeUsernameTaken)
	}
	if err := h.register("alice2", "new@example.com"); err != nil {
		t.Fatalf("换了名字重试: %v", err)
	}
	h.wait()
	if m := h.box.last(t, "new@example.com"); m.Code == "" {
		t.Fatal("没有发码")
	}
}

// 准入在第一步就查: 名单外的人不收码, 也不扣发信名额、不查用户名。
func TestRegistration_第一步也查准入(t *testing.T) {
	adm, err := localaccount.AdmitEmailDomains("corp.example")
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *localaccount.Config) { c.Admission = adm })
	h.user("alice", "alice@corp.example", strongPassword)
	finds := h.dir.finds
	wantCode(t, h.register("alice", "eve@elsewhere.example"), localaccount.CodeAdmissionDenied)
	h.wait()
	if n := len(h.box.all()); n != 0 || h.dir.finds != finds {
		t.Errorf("被拒的人: 发出 %d 封信, 查了 %d 次标识", n, h.dir.finds-finds)
	}
	if err := h.register("bob", "bob@corp.example"); err != nil {
		t.Fatalf("名单里的: %v", err)
	}
}

// askedInbox 数「发信可用吗」被问了几次。
type askedInbox struct {
	*inbox
	asked atomic.Int32
}

func (b *askedInbox) MessageAvailable(ctx context.Context) bool {
	b.asked.Add(1)
	return b.inbox.MessageAvailable(ctx)
}

// requestCalls 只数请求路径上的标识查询 (请求之外的投递带着期限)。
type requestCalls struct {
	localaccount.IdentifierStore
	n atomic.Int32
}

func (s *requestCalls) hit(ctx context.Context) {
	if _, background := ctx.Deadline(); !background {
		s.n.Add(1)
	}
}

func (s *requestCalls) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	s.hit(ctx)
	return s.IdentifierStore.FindByIdentifier(ctx, id)
}

func (s *requestCalls) ListIdentifiers(ctx context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	s.hit(ctx)
	return s.IdentifierStore.ListIdentifiers(ctx, id)
}

// 邮箱占没占, 第一步问「发信可用吗」与查标识的次数都一样; 占了的通知寄到账号存着的地址, 不寄给形近邮箱的主人。
func TestRegistration_邮箱已占时的通知(t *testing.T) {
	var box *askedInbox
	var ids *requestCalls
	h := newHarness(t, func(c *localaccount.Config) {
		box = &askedInbox{inbox: c.Messages.(*inbox)}
		c.Messages = box
		ids = &requestCalls{IdentifierStore: looseEmails{c.Identifiers.(*directory)}}
		c.Identifiers = ids
	})
	h.user("alice", "alice@example.com", strongPassword)
	var asked, looked []int32
	for i, address := range []string{"àlice@example.com", "somebody@example.com"} {
		box.asked.Store(0)
		ids.n.Store(0)
		if err := h.register([]string{"mallory", "somebody"}[i], address); err != nil {
			t.Fatal(err)
		}
		h.wait()
		asked, looked = append(asked, box.asked.Load()), append(looked, ids.n.Load())
	}
	if asked[0] != asked[1] || looked[0] != looked[1] {
		t.Errorf("邮箱占了、没占: 问「发信可用吗」%v 次, 请求路径上查标识 %v 次, 应当相同", asked, looked)
	}
	for _, m := range h.box.all() {
		if m.Notice == messages.NoticeExistingAccount && m.To != "alice@example.com" || strings.HasPrefix(m.To, "à") {
			t.Errorf("通知寄到了 %s", m.To)
		}
	}
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeExistingAccount || m.Code != "" {
		t.Errorf("账号存着的地址应收到通知: %+v", m)
	}
}

// pendingCreator 建出来的账号先停用着, 等管理员放行。
type pendingCreator struct{ *directory }

func (p pendingCreator) CreateLocalUser(ctx context.Context, u localaccount.NewLocalUser) (account.UserID, error) {
	id, err := p.directory.CreateLocalUser(ctx, u)
	if err == nil {
		p.setEnabled(id, false)
	}
	return id, err
}

// 注册之后账号待审核 (或建好之后某一步失败): 报错的同时交回新账号的编号; 没建出来的不交。
func TestRegistration_账号建好之后的失败带着编号(t *testing.T) {
	ctx := context.Background()
	complete := func(h *harness) (*localaccount.Registered, error) {
		if err := h.register("zed", "zed@example.com"); err != nil {
			t.Fatal(err)
		}
		return h.a.Registration.Complete(ctx, localaccount.Registration{Username: "zed", Email: "zed@example.com", Code: h.codeFor("zed@example.com"), Password: strongPassword})
	}
	h := newHarness(t, func(c *localaccount.Config) { c.Creator = pendingCreator{c.Creator.(*directory)} })
	got, err := complete(h)
	wantCode(t, err, localaccount.CodeAccountDisabled)
	if got == nil || got.UserID == "" || got.Step != nil || !h.dir.exists(got.UserID) {
		t.Fatalf("待审核: 应交回新账号的编号, 得到 %+v", got)
	}
	h = newHarness(t, func(c *localaccount.Config) { c.Passwords = failingSaves{c.Passwords.(*directory)} })
	if got, err = complete(h); !errors.Is(err, localaccount.CodeLookupUnavailable) || got == nil || !h.dir.exists(got.UserID) {
		t.Fatalf("口令没写进去: 应交回新账号的编号, 得到 (%+v, %v)", got, err)
	}
	h = newHarness(t)
	h.dir.failSave = true
	if got, err = complete(h); err == nil || got != nil {
		t.Fatalf("账号没建出来: 不该有结果, 得到 (%+v, %v)", got, err)
	}
}

// failingSaves 写不进口令。
type failingSaves struct{ *directory }

func (failingSaves) SavePassword(context.Context, account.UserID, string, localaccount.PasswordRecord) (bool, error) {
	return false, errStoreDown
}

// 注册第二步与找回、凭设定码设口令同一道来源限次: 码不对计进来源维度, 到了门槛之后一律被限, 也不再查泄露库。
func TestRegistration_第二步按来源限次(t *testing.T) {
	ctx := context.Background()
	leak := &leakedPrefix{}
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Password.Breach = leak })
	if err := h.register("carol", "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("carol@example.com")
	complete := func(name, code string) error {
		_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: name, Email: name + "@example.com", Code: code, Password: strongPassword})
		return err
	}
	for range h.a.ThrottleRules().SourceThreshold {
		wantCode(t, complete("nobody", "000000"), localaccount.CodeInvalidCode)
	}
	checks := leak.checks.Load()
	if e := wantCode(t, complete("carol", code), localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("应是来源维度: %+v", e)
	}
	if n := leak.checks.Load(); n != checks {
		t.Errorf("被限的来源又查了 %d 次泄露库", n-checks)
	}
	h.source = "203.0.113.200"
	if err := complete("carol", code); err != nil {
		t.Errorf("换一个来源照样注册得成: %v", err)
	}
}

// lateFailures 取码的那一刻, 同一来源别处的失败正好把来源维度计满。
type lateFailures struct {
	localaccount.CodeStore
	fill func()
}

func (s *lateFailures) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	s.fill()
	return s.CodeStore.FindPendingCode(ctx, purpose, subject)
}

// 码是对的, 判定之前来源刚好到了门槛: 被限, 不建号, 码还在; 换一个来源照样注册得成。
func TestRegistration_核对期间来源到了门槛(t *testing.T) {
	ctx := context.Background()
	late := &lateFailures{fill: func() {}}
	h := newHarness(t, func(c *localaccount.Config) { late.CodeStore, c.Codes = c.Codes, late })
	if err := h.register("carol", "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	req := localaccount.Registration{Username: "carol", Email: "carol@example.com", Code: h.codeFor("carol@example.com"), Password: strongPassword}
	late.fill = func() {
		for range h.a.ThrottleRules().SourceThreshold {
			if err := bump(h, localaccount.CounterLoginSource, "203.0.113.7"); err != nil {
				t.Fatal(err)
			}
		}
	}
	out, err := h.a.Registration.Complete(ctx, req)
	if e := wantCode(t, err, localaccount.CodeThrottled); out != nil || e.Dimension != localaccount.DimensionSource || len(h.dir.allIdentifiers()) != 0 {
		t.Errorf("被限时不建号: %+v, %+v, 标识 %v", out, e, h.dir.allIdentifiers())
	}
	late.fill, h.source = func() {}, "203.0.113.200"
	if _, err := h.a.Registration.Complete(ctx, req); err != nil {
		t.Errorf("码应还在: %v", err)
	}
}
