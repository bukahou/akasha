package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 凭码设口令的三个入口: 新口令过不了只看输入的规则时, 码不被占用 —— 比码的尝试上限多交几次不合规则的新口令,
// 之后交一个合规则的照样能用这个码。
func TestPrecheck_被拒的新口令不占码的名额(t *testing.T) {
	ctx := context.Background()
	weak := []struct{ password, problem string }{
		{"short", localaccount.ProblemTooShort},
		{"password", localaccount.ProblemCommon},
		{"bad\x00password", localaccount.ProblemInvalidCharacters},
	}
	cases := []struct {
		name string
		// setup 准备好一个待用的码, 返回凭这个码设口令的调用
		setup func(h *harness) func(password string) (*localaccount.Step, error)
	}{
		{"找回", func(h *harness) func(string) (*localaccount.Step, error) {
			h.user("alice", "alice@example.com", strongPassword)
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
				t.Fatal(err)
			}
			code := h.codeFor("alice@example.com")
			return func(pw string) (*localaccount.Step, error) {
				return h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: code, NewPassword: pw})
			}
		}},
		{"凭设定码设口令", func(h *harness) func(string) (*localaccount.Step, error) {
			id := h.dir.add("bob", "bob@example.com", true, "")
			code, err := localaccount.IssueSetupCodeForTest(ctx, h.a, id)
			if err != nil {
				t.Fatal(err)
			}
			return func(pw string) (*localaccount.Step, error) {
				return h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "bob", Code: code, Password: pw})
			}
		}},
		{"注册", func(h *harness) func(string) (*localaccount.Step, error) {
			if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "carol", Email: "carol@example.com"}); err != nil {
				t.Fatal(err)
			}
			code := h.codeFor("carol@example.com")
			return func(pw string) (*localaccount.Step, error) {
				reg, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "carol", Email: "carol@example.com", Code: code, Password: pw})
				if err != nil {
					return nil, err
				}
				return reg.Step, nil
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			submit := c.setup(h)
			limit := max(h.a.Policy().Codes.MaxAttempts, h.a.Policy().Codes.SetupMaxAttempts)
			for i := range limit + 1 {
				w := weak[i%len(weak)]
				_, err := submit(w.password)
				if e := wantCode(t, err, localaccount.CodePasswordRejected); len(e.Problems) == 0 || e.Problems[0].Problem != w.problem {
					t.Fatalf("第 %d 次 (%q): %+v", i+1, w.password, e.Problems)
				}
			}
			step, err := submit(strongPassword)
			if err != nil || step.State != localaccount.StepDone {
				t.Fatalf("被拒的新口令把码用废了: %v", err)
			}
		})
	}
}

// 注册时「与这次提交的用户名或邮箱相同」也在核对码之前查 (两者都在请求里, 不用先找账号)。
func TestPrecheck_注册时与提交的标识相同(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "carol", Email: "carol.smith@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "carol", Email: "carol.smith@example.com", Code: "000000", Password: "carol.smith"})
	if e := wantCode(t, err, localaccount.CodePasswordRejected); e.Problems[0].Problem != localaccount.ProblemSameAsIdentifier {
		t.Fatalf("%+v", e.Problems)
	}
}

// 被规则拒掉的新口令不碰任何存储: 账号在不在, 请求路径上的存储调用都是零次 (调用次数不随账号在不在而变的不变量照旧)。
func TestPrecheck_被拒时不碰存储(t *testing.T) {
	calls := &callCounter{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Users = countedUsers{c.Users, calls}
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.Passwords = countedPasswords{c.Passwords, calls}
		c.Codes = countedCodes{c.Codes, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
	})
	h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	runs := map[string]func(existing bool) error{
		"找回完成": func(existing bool) error {
			addr := map[bool]string{true: "alice@example.com", false: "nobody@example.com"}[existing]
			_, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: addr, Code: "000000", NewPassword: "short"})
			return err
		},
		"凭设定码设口令": func(existing bool) error {
			name := map[bool]string{true: "alice", false: "nobody"}[existing]
			_, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: name, Code: "AAAA", Password: "short"})
			return err
		},
	}
	for name, run := range runs {
		for _, existing := range []bool{true, false} {
			calls.take()
			if err := run(existing); localaccount.CodeOf(err) != localaccount.CodePasswordRejected {
				t.Fatalf("%s (账号在: %v): %v", name, existing, err)
			}
			if n := calls.take(); n != 0 {
				t.Errorf("%s (账号在: %v): 被拒之前有 %d 次存储调用", name, existing, n)
			}
		}
	}
}
