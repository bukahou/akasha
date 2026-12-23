package localaccount_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 核对 (旧口令、码) 之后到写入新口令之间隔着一次哈希 (改口令时还隔着泄露检查)。这期间口令被别人换了或去掉了, 后写的一方不得
// 盖掉先写的。

// midwaySaves 写新口令的那一刻: 挂上 then 之后, 下一次写之前先把它跑完 (只跑一次)。
type midwaySaves struct {
	localaccount.PasswordStore
	then atomic.Pointer[func()]
}

func (c *midwaySaves) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	if f := c.then.Swap(nil); f != nil {
		(*f)()
	}
	return c.PasswordStore.SavePassword(ctx, id, oldHash, rec)
}

func (c *midwaySaves) next(f func()) { c.then.Store(&f) }

func midwayHarness(t *testing.T) (*harness, *midwaySaves) {
	t.Helper()
	mid := &midwaySaves{}
	return newHarness(t, func(c *localaccount.Config) { mid.PasswordStore, c.Passwords = c.Passwords, mid }), mid
}

// revokeNow 管理员怀疑被盗: 立即去掉旧口令, 交回一个设定码。
func (h *harness) revokeNow(id account.UserID) *localaccount.SetupCode {
	h.t.Helper()
	out, err := h.a.Admin.IssueSetupCode(context.Background(), localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *harness) acceptSetup(c *localaccount.SetupCode, password string) (*localaccount.Step, error) {
	return h.a.Registration.AcceptSetup(context.Background(), localaccount.SetupAcceptance{Identifier: c.Identifier, Code: c.Code, Password: password})
}

func (h *harness) startRecovery(address string) string {
	h.t.Helper()
	if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: address}); err != nil {
		h.t.Fatal(err)
	}
	return h.codeFor(address)
}

func (h *harness) recover(address, code, password string) (*localaccount.Step, error) {
	return h.a.Recovery.Complete(context.Background(), localaccount.RecoveryCompletion{Address: address, Code: code, NewPassword: password})
}

func TestPassword_先换口令的一方赢(t *testing.T) {
	const mail, winner, loser = "alice@example.com", "the winning passphrase", "the losing passphrase"
	revoked := func(h *harness, id account.UserID) func(*testing.T) { // 管理员去掉口令: 本人的设定码照样能用
		setup := h.revokeNow(id)
		return func(t *testing.T) {
			if rec := h.dir.password(id); rec.Hash != "" {
				t.Fatalf("口令已被去掉, 后写的一方又设上了: %+v", rec)
			}
			step, err := h.acceptSetup(setup, winner)
			mustDone(t, step, err, id)
		}
	}
	changed := func(h *harness, id account.UserID) func(*testing.T) { // 本人改了口令: 新口令照样能登录
		if _, err := h.change(id, strongPassword, winner, ""); err != nil {
			h.t.Fatal(err)
		}
		return func(t *testing.T) {
			step, err := h.signIn("alice", winner)
			mustDone(t, step, err, id)
		}
	}
	for name, tc := range map[string]struct {
		// prepare 走到只差最后一步, 返回那一步
		prepare func(h *harness, id account.UserID) func() error
		midway  func(h *harness, id account.UserID) func(*testing.T)
		want    localaccount.Code
		reason  string // 事件的 Reason
	}{
		"改口令中途, 管理员去掉了口令": {reason: "change_password", want: localaccount.CodeInvalidCredentials, midway: revoked, prepare: func(h *harness, id account.UserID) func() error {
			return func() error { _, err := h.change(id, strongPassword, loser, ""); return err }
		}},
		"改口令中途, 另一处也改了": {reason: "change_password", want: localaccount.CodeInvalidCredentials, midway: changed, prepare: func(h *harness, id account.UserID) func() error {
			return func() error { _, err := h.change(id, strongPassword, loser, ""); return err }
		}},
		"完成找回中途, 本人改了口令": {reason: "recover_password", want: localaccount.CodeInvalidCode, midway: changed, prepare: func(h *harness, id account.UserID) func() error {
			code := h.startRecovery(mail)
			return func() error { _, err := h.recover(mail, code, loser); return err }
		}},
		"完成找回中途, 管理员去掉了口令": {reason: "recover_password", want: localaccount.CodeInvalidCode, midway: revoked, prepare: func(h *harness, id account.UserID) func() error {
			code := h.startRecovery(mail)
			return func() error { _, err := h.recover(mail, code, loser); return err }
		}},
		"凭设定码设口令中途, 本人改了口令": {reason: "setup_password", want: localaccount.CodeInvalidCode, midway: changed, prepare: func(h *harness, id account.UserID) func() error {
			setup, err := h.a.Admin.IssueSetupCode(context.Background(), localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn})
			if err != nil {
				h.t.Fatal(err)
			}
			return func() error { _, err := h.acceptSetup(setup, loser); return err }
		}},
		"登录后必须改口令中途, 管理员去掉了口令": {reason: "sign_in_flow", want: localaccount.CodeFlowExpired, midway: revoked, prepare: func(h *harness, id account.UserID) func() error {
			h.dir.setMustChange(id)
			step, err := h.signIn("alice", strongPassword)
			if err != nil {
				h.t.Fatal(err)
			}
			return func() error {
				_, err := h.a.SignIn.ResolveAction(context.Background(), step.Flow, localaccount.NewPassword(loser))
				if _, again := h.a.SignIn.ResolveAction(context.Background(), step.Flow, localaccount.NewPassword(loser)); localaccount.CodeOf(again) != localaccount.CodeFlowExpired {
					h.t.Errorf("流程应已作废, 再交一次: %v", again)
				}
				return err
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, mid := midwayHarness(t)
			id := h.user("alice", mail, strongPassword)
			last := tc.prepare(h, id)
			h.wait()
			var check func(*testing.T)
			var stored localaccount.PasswordRecord
			var sent, live int
			mid.next(func() {
				check = tc.midway(h, id)
				h.wait()
				h.session(id, "signed in after the change")
				stored, sent = h.dir.password(id), len(h.box.all())
				h.ev.reset()
				list, _ := h.sessions.ListUserSessions(context.Background(), id)
				live = len(list)
			})
			err := last()
			h.wait()
			wantCode(t, err, tc.want)
			if h.dir.password(id) != stored {
				t.Fatal("后写的一方盖掉了先写的")
			}
			h.ev.wantStaleRejected(t, id, tc.reason)
			for _, k := range []audit.Kind{audit.PasswordChanged, audit.PasswordReset, audit.SetupCodeAccepted, audit.PasswordInitialized} {
				if h.ev.has(k) {
					t.Errorf("没写成, 不该有事件 %s", k)
				}
			}
			if list, _ := h.sessions.ListUserSessions(context.Background(), id); len(list) != live || len(h.box.all()) != sent {
				t.Errorf("没写成时不踢会话、不发通知: 会话 %d → %d, 信 %d → %d", live, len(list), sent, len(h.box.all()))
			}
			h.clk.advance(time.Minute)
			check(t)
		})
	}
}

// 邀请 (发码时没有口令): 设口令中途应用自己写了一个 ⇒ 码作废, 不盖掉它。
func TestSetup_设口令中途应用写了一个(t *testing.T) {
	h, mid := midwayHarness(t)
	id := h.dir.add("bob", "", false, "")
	setup, err := h.a.Admin.IssueSetupCode(context.Background(), localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
	if err != nil {
		t.Fatal(err)
	}
	mid.next(func() { h.dir.setPassword(id, localaccount.PasswordRecord{Hash: "written-by-the-app"}) })
	_, err = h.acceptSetup(setup, strongPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
	h.ev.wantStaleRejected(t, id, "setup_password")
	if got := h.dir.password(id).Hash; got != "written-by-the-app" {
		t.Fatalf("应用写的口令被盖掉了: %q", got)
	}
}

// 刚建的号不该已经有口令 (建号的实现自己写了口令列): 报配置错误, 不当成功。
func TestPassword_建号时已写了口令列(t *testing.T) {
	ctx := context.Background()
	presetHarness := func(t *testing.T) *harness {
		return newHarness(t, func(c *localaccount.Config) { c.Creator = presetCreator{c.Creator.(*directory)} })
	}
	t.Run("注册", func(t *testing.T) {
		h := presetHarness(t)
		if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "carol", Email: "carol@example.com"}); err != nil {
			t.Fatal(err)
		}
		_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Email: "carol@example.com", Code: h.codeFor("carol@example.com"), Username: "carol", Password: strongPassword})
		wantCode(t, err, localaccount.CodeMisconfigured)
		if h.ev.has(audit.AccountRegistered) {
			t.Error("没写进口令, 不该报注册成功")
		}
	})
	t.Run("启动时建号", func(t *testing.T) {
		h := presetHarness(t)
		_, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword})
		wantCode(t, err, localaccount.CodeMisconfigured)
		if !strings.Contains(err.Error(), "CreateLocalUser") {
			t.Errorf("错误要指出是建号的实现写了口令列: %v", err)
		}
		if h.ev.has(audit.AccountBootstrapped) {
			t.Error("没写进口令, 不该报建号成功")
		}
	})
}

// presetCreator 建号时在口令列里写了占位值 (故意做错)。
type presetCreator struct{ *directory }

func (p presetCreator) CreateLocalUser(ctx context.Context, u localaccount.NewLocalUser) (account.UserID, error) {
	id, err := p.directory.CreateLocalUser(ctx, u)
	if err == nil {
		p.setPassword(id, localaccount.PasswordRecord{Hash: "!"})
	}
	return id, err
}
