package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func TestMethods_List(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	list, err := h.a.Methods.List(ctx, id)
	if err != nil || len(list) != 1 || list[0].Kind != localaccount.MethodPassword || list[0].Removable {
		t.Fatalf("只有口令: %+v (%v)", list, err)
	}
	h.dir.link(id, "up", "s-1")
	list, _ = h.a.Methods.List(ctx, id)
	if len(list) != 2 || !list[0].Removable || !list[1].Removable || list[1].Provider != "up" || list[1].Subject != "s-1" || list[1].ID != "up:s-1" {
		t.Fatalf("口令 + 上游: %+v", list)
	}
	upOnly := h.dir.add("bob", "", false, "")
	h.dir.link(upOnly, "up", "s-2")
	list, _ = h.a.Methods.List(ctx, upOnly)
	if len(list) != 1 || list[0].Kind != localaccount.MethodUpstream || list[0].Removable {
		t.Fatalf("只有上游 (认不出的口令不算): %+v", list)
	}
	if _, err := h.a.Methods.List(ctx, "nobody"); !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("不存在的用户: %v", err)
	}
	// 管理面看得到停用的账号
	h.dir.setEnabled(id, false)
	if list, err := h.a.Admin.Methods(ctx, id); err != nil || len(list) != 2 {
		t.Fatalf("管理面: %+v (%v)", list, err)
	}
}

func TestLinkUpstream(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	other := h.user("bob", "bob@example.com", strongPassword)
	up := localaccount.UpstreamIdentity{Provider: "up", Subject: "s-1", Email: "someone@example.net"}
	if err := h.a.Methods.LinkUpstream(ctx, h.proof(id), up); err != nil {
		t.Fatal(err)
	}
	if ev, ok := h.ev.find(audit.IdentityLinked); !ok || ev.Provider != "up" || ev.UserID != id {
		t.Fatalf("identity.linked: %+v", ev)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeIdentityLinked {
		t.Fatalf("绑定必发通知: %+v", m)
	}
	// 再绑一次: 成功, 不再发事件与通知
	h.ev.reset()
	before := len(h.box.all())
	if err := h.a.Methods.LinkUpstream(ctx, h.proof(id), up); err != nil || h.ev.has(audit.IdentityLinked) {
		t.Fatalf("已属本账号: %v", err)
	}
	h.wait()
	if len(h.box.all()) != before {
		t.Fatal("已属本账号时又发了通知")
	}
	// 已属别的账号: 不合并
	if err := h.a.Methods.LinkUpstream(ctx, h.proof(other), up); !errors.Is(err, localaccount.CodeIdentityTaken) {
		t.Fatalf("别人的身份: %v", err)
	}
	if ev, ok := h.ev.find(audit.IdentityLinkFailed); !ok || ev.Reason != string(localaccount.CodeIdentityTaken) {
		t.Fatalf("identity.link_failed: %+v", ev)
	}
	if ids, _ := h.dir.ListIdentities(ctx, other); len(ids) != 0 {
		t.Fatal("别人的身份被绑了过来")
	}
	// 凭证: 不够新、等级不够
	stale := h.proof(id)
	h.clk.advance(11 * time.Minute)
	if err := h.a.Methods.LinkUpstream(ctx, stale, localaccount.UpstreamIdentity{Provider: "up", Subject: "s-2"}); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("凭证不够新: %v", err)
	}
	if err := h.a.Methods.LinkUpstream(ctx, localaccount.Authentication{UserID: id, At: h.clk.now()}, localaccount.UpstreamIdentity{Provider: "up", Subject: "s-2"}); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("没有等级的凭证: %v", err)
	}
	if err := h.a.Methods.LinkUpstream(ctx, h.proof(id), localaccount.UpstreamIdentity{Provider: "up"}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("缺上游编号: %v", err)
	}
}

// 「最后一种」在口令与上游的各种组合下 (去掉口令、解绑一个上游)。
func TestLastSignInMethod_组合(t *testing.T) {
	cases := []struct {
		name        string
		password    bool
		upstreams   int
		removePw    error // 去掉口令的结果
		unlinkFirst error // 解绑第一个上游的结果
	}{
		{"只有口令", true, 0, localaccount.CodeLastSignInMethod, nil},
		{"只有一个上游", false, 1, nil, localaccount.CodeLastSignInMethod},
		{"口令 + 一个上游", true, 1, nil, nil},
		{"两个上游", false, 2, nil, nil},
		{"口令 + 两个上游", true, 2, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setup := func() (*harness, account.UserID) {
				h := newHarness(t)
				var id account.UserID
				if c.password {
					id = h.user("alice", "alice@example.com", strongPassword)
				} else {
					id = h.dir.add("alice", "alice@example.com", true, "")
				}
				for i := range c.upstreams {
					h.dir.link(id, "up", string(rune('a'+i)))
				}
				return h, id
			}
			ctx := context.Background()
			h, id := setup()
			err := h.a.Password.Remove(ctx, h.proof(id))
			if c.removePw != nil {
				wantCode(t, err, localaccount.CodeLastSignInMethod)
				if h.dir.password(id).Hash == "" {
					t.Fatal("被拒时去掉了口令")
				}
			} else if err != nil {
				t.Fatalf("去掉口令: %v", err)
			}
			h, id = setup()
			if c.upstreams == 0 {
				return
			}
			err = h.a.Methods.UnlinkUpstream(ctx, h.proof(id), "up", "a")
			ids, _ := h.dir.ListIdentities(ctx, id)
			if c.unlinkFirst != nil {
				wantCode(t, err, localaccount.CodeLastSignInMethod)
				if len(ids) != c.upstreams {
					t.Fatal("被拒时解绑了")
				}
			} else if err != nil || len(ids) != c.upstreams-1 {
				t.Fatalf("解绑: %v (剩 %d)", err, len(ids))
			}
		})
	}
}

func TestPasswordRemove(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	h.dir.link(id, "up", "s-1")
	if err := h.a.Password.Remove(ctx, h.proof(id)); err != nil {
		t.Fatal(err)
	}
	if rec := h.dir.password(id); rec.Hash != "" {
		t.Fatalf("口令还在: %+v", rec)
	}
	if !h.ev.has(audit.PasswordRemoved) {
		t.Fatal("没有 password.removed")
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticePasswordRemoved {
		t.Fatalf("通知: %+v", m)
	}
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("去掉口令之后还能用口令登录: %v", err)
	}
	// 再去一次: 本来就没有, 什么都不做
	h.ev.reset()
	if err := h.a.Password.Remove(ctx, h.proof(id)); err != nil || h.ev.has(audit.PasswordRemoved) {
		t.Fatalf("没有口令时: %v", err)
	}
	// 解绑通知 (可关) 与事件
	h.dir.link(id, "up", "s-2")
	if err := h.a.Methods.UnlinkUpstream(ctx, h.proof(id), "up", "s-1"); err != nil {
		t.Fatal(err)
	}
	if ev, ok := h.ev.find(audit.IdentityUnlinked); !ok || ev.Provider != "up" {
		t.Fatalf("identity.unlinked: %+v", ev)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeIdentityUnlinked {
		t.Fatalf("解绑通知: %+v", m)
	}
	// 没绑在这个账号上 (上游编号不对, 或把上游名当成身份键): identity_not_linked, 什么都不做
	h.ev.reset()
	for _, c := range [][2]string{{"up", "no-such"}, {"up-name", "s-1"}} {
		if err := h.a.Methods.UnlinkUpstream(ctx, h.proof(id), c[0], c[1]); !errors.Is(err, localaccount.CodeIdentityNotLinked) || h.ev.has(audit.IdentityUnlinked) {
			t.Fatalf("没绑的身份 %v: %v", c, err)
		}
	}
	stale := h.proof(id)
	stale.At = stale.At.Add(-time.Hour)
	if err := h.a.Password.Remove(ctx, stale); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("凭证不够新: %v", err)
	}
}

// hookedPasswords RemovePassword 动手之前跑一次 before (插进一个并发的请求)。
type hookedPasswords struct {
	localaccount.PasswordStore
	before func()
}

func (p *hookedPasswords) RemovePassword(ctx context.Context, id account.UserID) error {
	if f := p.before; f != nil {
		p.before = nil
		f()
	}
	return p.PasswordStore.RemovePassword(ctx, id)
}

// 并发地去掉口令与解绑仅剩的上游身份: 两边都在「还有两种」时数过; 删完再数一遍, 一种都不剩的一方放回去 ⇒ 至少留下一种。
func TestLastSignInMethod_并发去掉最后两种(t *testing.T) {
	var hp *hookedPasswords
	h := newHarness(t, func(c *localaccount.Config) {
		hp = &hookedPasswords{PasswordStore: c.Passwords}
		c.Passwords = hp
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	h.dir.link(id, "example", "sub-1")
	ctx := context.Background()
	var unlinkErr error
	hp.before = func() { unlinkErr = h.a.Methods.UnlinkUpstream(ctx, h.proof(id), "example", "sub-1") }
	removeErr := h.a.Password.Remove(ctx, h.proof(id))
	methods, err := h.a.Methods.List(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(methods) == 0 {
		t.Fatalf("两边都成功了, 账号一种登录方式都不剩 (去掉口令 %v, 解绑 %v)", removeErr, unlinkErr)
	}
	if localaccount.CodeOf(removeErr) != localaccount.CodeLastSignInMethod && localaccount.CodeOf(unlinkErr) != localaccount.CodeLastSignInMethod {
		t.Fatalf("应有一方得到 last_sign_in_method: %v, %v", removeErr, unlinkErr)
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}
