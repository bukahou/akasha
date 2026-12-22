package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 必须验证邮箱、却发不出码: 没验证过的人登录之后永远完不成那项待办。构造时就报出来。
func TestNewAccounts_必须验证邮箱要发得出码(t *testing.T) {
	for _, drop := range map[string]func(c *localaccount.Config){
		"没有验证码存储": func(c *localaccount.Config) { c.Codes = nil },
		"没有发信":    func(c *localaccount.Config) { c.Messages = nil },
	} {
		_, err := tryHarness(t, func(c *localaccount.Config) {
			c.Policy.RequireVerifiedEmail, c.Policy.Registration = true, localaccount.RegistrationClosed
			drop(c)
		})
		wantCode(t, err, localaccount.CodeMisconfigured)
	}
	if _, err := tryHarness(t, func(c *localaccount.Config) { c.Policy.RequireVerifiedEmail = true }); err != nil {
		t.Errorf("都给了: %v", err)
	}
}

// 应用的钩子交回库自己的、现在完成不了的待办: 报配置错误, 不让人卡在一项做不完的待办里; 做得完的照常。
func TestHooks_完成不了的待办报配置错误(t *testing.T) {
	for _, c := range []struct {
		name   string
		action localaccount.RequiredAction
		mutate func(c *localaccount.Config)
		ok     bool
	}{
		{"开第二因素", localaccount.ActionEnableSecondFactor, nil, false},
		{"验邮箱, 没配发信", localaccount.ActionVerifyEmail, func(c *localaccount.Config) { c.Messages = nil }, false},
		{"验邮箱, 没配验证码", localaccount.ActionVerifyEmail, func(c *localaccount.Config) {
			c.Codes, c.Policy.Registration = nil, localaccount.RegistrationClosed
		}, false},
		{"验邮箱", localaccount.ActionVerifyEmail, nil, true},
		{"改口令", localaccount.ActionChangePassword, nil, true},
		{"应用自己的", "accept_terms", nil, true},
	} {
		h := newHarness(t, func(cfg *localaccount.Config) {
			cfg.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
				return []localaccount.RequiredAction{c.action}, nil
			}
			if c.mutate != nil {
				c.mutate(cfg)
			}
		})
		h.user("alice", "alice@example.com", strongPassword)
		step, err := h.signIn("alice", strongPassword)
		if c.ok {
			if err != nil || step.State != localaccount.StepNeedAction {
				t.Errorf("%s: %+v, %v", c.name, step, err)
			}
			continue
		}
		if localaccount.CodeOf(err) != localaccount.CodeMisconfigured || !strings.Contains(err.Error(), string(c.action)) {
			t.Errorf("%s: 期望写明是哪一项的配置错误, 得到 (%+v, %v)", c.name, step, err)
		}
	}
}

// 「必须改口令」: 交回和现在相同的口令不算改过 (启动参数里的口令会一直用下去); 换一个就行。
func TestResolveAction_必须改口令不收相同的(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "admin", Password: strongPassword}); err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("admin", strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.resolve(step.Flow, localaccount.NewPassword(strongPassword))
	if e := wantCode(t, err, localaccount.CodePasswordRejected); len(e.Problems) != 1 || e.Problems[0].Problem != "same_as_current" {
		t.Fatalf("%+v", e.Problems)
	}
	if done, err := h.resolve(step.Flow, localaccount.NewPassword("another good passphrase")); err != nil || done.State != localaccount.StepDone {
		t.Fatalf("换一个: %v", err)
	}
	if _, err := h.signIn("admin", "another good passphrase"); err != nil {
		t.Fatal(err)
	}
}

// 登录待办里发的验证码, 用上之前账号已经有了别的已验证邮箱: 作废, 不能悄悄换掉它; 接着验现在这个就行。
func TestResolveAction_验证码不换掉已验证的邮箱(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.RequireVerifiedEmail = true })
	id := h.user("alice", "", strongPassword)
	step, err := h.signIn("alice", strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, localaccount.VerificationCodeRequest{Flow: step.Flow, Address: "first@example.com"}); err != nil {
		t.Fatal(err)
	}
	stale := h.codeFor("first@example.com")
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "owner@example.com", Verified: true}); err != nil {
		t.Fatal(err)
	}
	_, err = h.resolve(step.Flow, localaccount.EmailCode(stale))
	wantCode(t, err, localaccount.CodeInvalidCode)
	if addr, verified := h.emailOf(id); addr != "owner@example.com" || !verified {
		t.Fatalf("已验证的邮箱被换成了 %s", addr)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, localaccount.VerificationCodeRequest{Flow: step.Flow}); err != nil {
		t.Fatal(err)
	}
	done, err := h.resolve(step.Flow, localaccount.EmailCode(h.codeFor("owner@example.com")))
	mustDone(t, done, err, id)
}

// 换了邮箱之后, 之前寄到旧邮箱的确认码过不了近期认证。
func TestStepUp_旧邮箱收到的确认码作废(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("alice", "old@example.com", strongPassword)
	step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("old@example.com")
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "new@example.org", Verified: true}); err != nil {
		t.Fatal(err)
	}
	_, err = h.a.StepUp.WithEmailCode(ctx, localaccount.EmailCodeStepUp{Flow: step.Flow, Code: code})
	wantCode(t, err, localaccount.CodeInvalidCode)
	h.clk.advance(h.a.Policy().Send.PerAddress.Cooldown)
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); err != nil {
		t.Fatal(err)
	}
	done, err := h.a.StepUp.WithEmailCode(ctx, localaccount.EmailCodeStepUp{Flow: step.Flow, Code: h.codeFor("new@example.org")})
	mustDone(t, done, err, id)
}
