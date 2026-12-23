package localaccount_test

import (
	"context"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 登录停在待办上的句柄随口令作废: 口令一换 (或被去掉), 凭旧口令走到一半的登录不能再往下走。

const acceptTerms localaccount.RequiredAction = "accept_terms"

// pendingHarness 登录之后有待办的一套: 必须验邮箱 (账号的邮箱还没验证时), 与 actions 里应用自己的待办。
func pendingHarness(t *testing.T, requireEmail bool, actions ...localaccount.RequiredAction) *harness {
	t.Helper()
	return newHarness(t, func(c *localaccount.Config) {
		c.Policy.RequireVerifiedEmail = requireEmail
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return actions, nil
		}
	})
}

func (h *harness) resolve(flow string, r localaccount.ActionResult) (*localaccount.Step, error) {
	return h.a.SignIn.ResolveAction(context.Background(), flow, r)
}

// mustPend 这一步应停在待办上, 返回句柄。
func mustPend(t *testing.T, step *localaccount.Step, err error, first localaccount.RequiredAction) string {
	t.Helper()
	if err != nil {
		t.Fatalf("期望停在 %s, 得到错误 %v", first, err)
	}
	if step.State != localaccount.StepNeedAction || step.Flow == "" || step.Actions[0] != first {
		t.Fatalf("期望停在 %s, 得到 %+v", first, step)
	}
	return step.Flow
}

func TestFlow_口令换过之后待办句柄作废(t *testing.T) {
	const mail, fresh, late = "alice@example.com", "the owner's new passphrase", "a passphrase set through the old flow"
	ctx := context.Background()
	// 三种待办: 各自停在哪一项上、拿着旧句柄往下走的那一步
	stops := map[string]struct {
		mustChange, requireEmail bool
		actions                  []localaccount.RequiredAction
		first                    localaccount.RequiredAction
		proceed                  func(h *harness, flow string) error
	}{
		"必须改口令": {mustChange: true, first: localaccount.ActionChangePassword, proceed: func(h *harness, flow string) error {
			_, err := h.resolve(flow, localaccount.NewPassword(late))
			return err
		}},
		"应用自己的待办": {actions: []localaccount.RequiredAction{acceptTerms}, first: acceptTerms, proceed: func(h *harness, flow string) error {
			_, err := h.resolve(flow, localaccount.ActionCompleted(acceptTerms))
			return err
		}},
		"必须验邮箱, 发码": {requireEmail: true, first: localaccount.ActionVerifyEmail, proceed: func(h *harness, flow string) error {
			return h.a.SignIn.SendVerificationCode(ctx, localaccount.VerificationCodeRequest{Flow: flow})
		}},
		"必须验邮箱, 交码": {requireEmail: true, first: localaccount.ActionVerifyEmail, proceed: func(h *harness, flow string) error {
			_, err := h.resolve(flow, localaccount.EmailCode("000000"))
			return err
		}},
	}
	// 口令换掉的几条路; 返回之后本人照样进得来
	moves := map[string]func(t *testing.T, h *harness, id account.UserID) func(t *testing.T){
		"本人用邮箱找回": func(t *testing.T, h *harness, id account.UserID) func(*testing.T) {
			if _, err := h.recover(mail, h.startRecovery(mail), fresh); err != nil {
				t.Fatal(err)
			}
			return func(t *testing.T) {
				if _, err := h.signIn("alice", fresh); err != nil {
					t.Fatalf("本人的新口令登录不了: %v", err)
				}
			}
		},
		"本人改口令": func(t *testing.T, h *harness, id account.UserID) func(*testing.T) {
			if _, err := h.change(id, strongPassword, fresh, ""); err != nil {
				t.Fatal(err)
			}
			return func(t *testing.T) {
				if _, err := h.signIn("alice", fresh); err != nil {
					t.Fatalf("本人的新口令登录不了: %v", err)
				}
			}
		},
		"管理员立即去掉口令": func(t *testing.T, h *harness, id account.UserID) func(*testing.T) {
			setup := h.revokeNow(id)
			return func(t *testing.T) {
				if _, err := h.acceptSetup(setup, fresh); err != nil {
					t.Fatalf("本人的设定码用不了: %v", err)
				}
			}
		},
	}
	for stopName, stop := range stops {
		for moveName, move := range moves {
			if stop.requireEmail && moveName == "本人用邮箱找回" {
				continue // 邮箱还没验证的账号不能找回
			}
			t.Run(stopName+"/"+moveName, func(t *testing.T) {
				h := pendingHarness(t, stop.requireEmail, stop.actions...)
				id := h.user("alice", mail, strongPassword)
				if stop.requireEmail {
					if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: mail}); err != nil {
						t.Fatal(err)
					}
				}
				if stop.mustChange {
					h.dir.setMustChange(id)
				}
				step, err := h.signIn("alice", strongPassword)
				flow := mustPend(t, step, err, stop.first)
				ownerGetsIn := move(t, h, id)
				h.wait()
				stored, sent := h.dir.password(id), len(h.box.all())
				h.ev.reset()

				wantCode(t, stop.proceed(h, flow), localaccount.CodeFlowExpired)
				h.wait()
				h.ev.wantStaleRejected(t, id, "sign_in_flow")
				if h.dir.password(id) != stored || len(h.box.all()) != sent || h.ev.has(audit.PasswordChanged) || h.ev.has(audit.VerificationCodeMismatch) {
					t.Fatalf("被拒时什么都不做: 口令 %+v → %+v, 信 %d → %d, 事件 %v", stored, h.dir.password(id), sent, len(h.box.all()), h.ev.kinds())
				}
				// 句柄就此作废, 不是「再试一次」
				wantCode(t, stop.proceed(h, flow), localaccount.CodeFlowExpired)
				ownerGetsIn(t)
			})
		}
	}
}

// saveHook 包一层 IdentifierStore: SaveIdentifier 写完之后跑一次 then。
type saveHook struct {
	localaccount.IdentifierStore
	then func()
}

func (s *saveHook) SaveIdentifier(ctx context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	err := s.IdentifierStore.SaveIdentifier(ctx, id, info)
	if f := s.then; f != nil {
		s.then = nil
		f()
	}
	return err
}

// 最后一项待办做到一半时口令换了: 不交出登录成功的结果 (交出之前再比对一次)。
func TestFlow_最后一步中途口令换了(t *testing.T) {
	const mail = "alice@example.com"
	hook := &saveHook{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Policy.RequireVerifiedEmail = true
		hook.IdentifierStore = c.Identifiers
		c.Identifiers = hook
	})
	id := h.user("alice", mail, strongPassword)
	if err := h.dir.SaveIdentifier(context.Background(), id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: mail}); err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("alice", strongPassword)
	flow := mustPend(t, step, err, localaccount.ActionVerifyEmail)
	if err := h.a.SignIn.SendVerificationCode(context.Background(), localaccount.VerificationCodeRequest{Flow: flow}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor(mail)
	hook.then = func() { h.revokeNow(id) }
	step, err = h.resolve(flow, localaccount.EmailCode(code))
	if err == nil {
		t.Fatalf("口令已被去掉, 仍交出了登录结果: %+v", step)
	}
	wantCode(t, err, localaccount.CodeFlowExpired)
	h.ev.wantStaleRejected(t, id, "sign_in_flow")
}

// 对照: 口令没被别人动过时, 三种待办接着走得完 —— 包括本人在这条流程里自己改了口令之后剩下的待办, 与登录时存量哈希
// 被就地升级的账号。
func TestFlow_口令没被别人动过时待办走得完(t *testing.T) {
	const mail, fresh = "alice@example.com", "the owner's new passphrase"
	ctx := context.Background()
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for name, mustChange := range map[string]bool{"没有必须改口令": false, "先改口令再做别的": true} {
		for hashName, hash := range map[string]string{"当前的哈希": "", "存量 bcrypt": string(legacy)} {
			t.Run(name+"/"+hashName, func(t *testing.T) {
				h := pendingHarness(t, true, acceptTerms)
				id := h.user("alice", "", strongPassword)
				if hash != "" {
					h.dir.setPassword(id, localaccount.PasswordRecord{Hash: hash})
				}
				if mustChange {
					h.dir.setMustChange(id)
				}
				step, err := h.signIn("alice", strongPassword)
				if hash != "" && h.dir.password(id).Hash == hash {
					t.Fatal("登录应把存量哈希换成当前的 (这条测试的前提)")
				}
				if mustChange {
					step, err = h.resolve(mustPend(t, step, err, localaccount.ActionChangePassword), localaccount.NewPassword(fresh))
				}
				flow := mustPend(t, step, err, localaccount.ActionVerifyEmail)
				if err := h.a.SignIn.SendVerificationCode(ctx, localaccount.VerificationCodeRequest{Flow: flow, Address: mail}); err != nil {
					t.Fatal(err)
				}
				step, err = h.resolve(flow, localaccount.EmailCode(h.codeFor(mail)))
				step, err = h.resolve(mustPend(t, step, err, acceptTerms), localaccount.ActionCompleted(acceptTerms))
				mustDone(t, step, err, id)
			})
		}
	}
}

// 设完口令直接登录的三条路 (注册、找回、凭设定码), 之后还有待办的: 照样走得完。
func TestFlow_设完口令之后的待办走得完(t *testing.T) {
	const mail, fresh = "alice@example.com", "a brand new passphrase"
	ctx := context.Background()
	finish := func(t *testing.T, h *harness, step *localaccount.Step, err error, id account.UserID) {
		t.Helper()
		step, err = h.resolve(mustPend(t, step, err, acceptTerms), localaccount.ActionCompleted(acceptTerms))
		mustDone(t, step, err, id)
	}
	t.Run("注册", func(t *testing.T) {
		h := pendingHarness(t, false, acceptTerms)
		if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "alice", Email: mail}); err != nil {
			t.Fatal(err)
		}
		out, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "alice", Email: mail, Code: h.codeFor(mail), Password: fresh})
		if err != nil {
			t.Fatal(err)
		}
		finish(t, h, out.Step, nil, out.UserID)
	})
	t.Run("找回", func(t *testing.T) {
		h := pendingHarness(t, false, acceptTerms)
		id := h.user("alice", mail, strongPassword)
		step, err := h.recover(mail, h.startRecovery(mail), fresh)
		finish(t, h, step, err, id)
	})
	t.Run("凭设定码", func(t *testing.T) {
		h := pendingHarness(t, false, acceptTerms)
		id := h.user("alice", mail, strongPassword)
		step, err := h.acceptSetup(h.revokeNow(id), fresh)
		finish(t, h, step, err, id)
	})
}

// 比对时读不出口令 (存储故障): 报存储故障, 句柄照旧可用。
func TestFlow_比对时读口令失败句柄照旧可用(t *testing.T) {
	h := pendingHarness(t, false, acceptTerms)
	id := h.user("alice", "alice@example.com", strongPassword)
	step, err := h.signIn("alice", strongPassword)
	flow := mustPend(t, step, err, acceptTerms)
	h.dir.failLoadPassword = true
	_, err = h.resolve(flow, localaccount.ActionCompleted(acceptTerms))
	wantCode(t, err, localaccount.CodeLookupUnavailable)
	h.dir.failLoadPassword = false
	step, err = h.resolve(flow, localaccount.ActionCompleted(acceptTerms))
	mustDone(t, step, err, id)
}

// 没有口令的账号、没配口令的应用: 流程没有口令可比, 待办照样走得完; 停在待办上时账号多出了一个口令 ⇒ 作废。
func TestFlow_没有口令的登录(t *testing.T) {
	ctx := context.Background()
	terms := func(c *localaccount.Config) {
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return []localaccount.RequiredAction{acceptTerms}, nil
		}
	}
	start := func(t *testing.T, h *harness) (account.UserID, string) {
		t.Helper()
		id := h.dir.add("alice", "alice@example.com", true, "")
		user := h.dir.user(id)
		step, err := localaccount.SignInWithoutPasswordForTest(ctx, h.a, &user)
		return id, mustPend(t, step, err, acceptTerms)
	}
	for name, mutate := range map[string]func(*localaccount.Config){
		"账号没有口令": func(*localaccount.Config) {},
		"应用没配口令": func(c *localaccount.Config) {
			c.Passwords, c.Policy.Password, c.Policy.Registration = nil, localaccount.PasswordPolicy{}, localaccount.RegistrationClosed
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, terms, mutate)
			id, flow := start(t, h)
			step, err := h.resolve(flow, localaccount.ActionCompleted(acceptTerms))
			mustDone(t, step, err, id)
		})
	}
	t.Run("中途多出了一个口令", func(t *testing.T) {
		h := newHarness(t, terms)
		id, flow := start(t, h)
		hash, err := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
		if err != nil {
			t.Fatal(err)
		}
		h.dir.setPassword(id, localaccount.PasswordRecord{Hash: hash})
		_, err = h.resolve(flow, localaccount.ActionCompleted(acceptTerms))
		wantCode(t, err, localaccount.CodeFlowExpired)
	})
}
