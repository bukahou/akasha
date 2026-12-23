package localaccount_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// leakedPrefix 以 leaked 开头的口令都在泄露库里; 记下查了几次。
type leakedPrefix struct{ checks atomic.Int32 }

func (l *leakedPrefix) Kind() string { return "test" }

func (l *leakedPrefix) Check(_ context.Context, plain string) (localaccount.BreachResult, error) {
	l.checks.Add(1)
	if strings.HasPrefix(plain, "leaked") {
		return localaccount.BreachResult{Verdict: localaccount.BreachFound, Count: 9}, nil
	}
	return localaccount.BreachResult{Verdict: localaccount.BreachClean}, nil
}

// 凭码设口令的三个入口: 泄露检查也在核对码之前。码是对的、新口令在泄露库里 (或与这次提交的登录名相同), 交多少次都不把码用掉。
func TestPrecheck_泄露的新口令不占码的名额(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		identifier string // 与它相同的口令也在核对码之前拒
		setup      func(h *harness) func(password string) error
	}{
		"找回": {"alice.smith@example.com", func(h *harness) func(string) error {
			h.user("alice", "alice.smith@example.com", strongPassword)
			code := h.startRecovery("alice.smith@example.com")
			return func(pw string) error { _, err := h.recover("alice.smith@example.com", code, pw); return err }
		}},
		"凭设定码设口令": {"bob.the.builder", func(h *harness) func(string) error {
			id := h.dir.add("bob.the.builder", "", false, "")
			out, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
			if err != nil {
				t.Fatal(err)
			}
			return func(pw string) error { _, err := h.acceptSetup(out, pw); return err }
		}},
		"注册": {"carol.jones@example.com", func(h *harness) func(string) error {
			if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "carol", Email: "carol.jones@example.com"}); err != nil {
				t.Fatal(err)
			}
			code := h.codeFor("carol.jones@example.com")
			return func(pw string) error {
				_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "carol", Email: "carol.jones@example.com", Code: code, Password: pw})
				return err
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *localaccount.Config) {
				c.Policy.Password.Breach, c.Policy.Password.RejectBreached = &leakedPrefix{}, true
				c.Policy.Codes.SetupMaxAttempts = 5
			})
			submit := c.setup(h)
			for i := range 2 * h.a.Policy().Codes.FailureLimit {
				pw, want := "leaked passphrase", localaccount.ProblemBreached
				if i%2 == 1 {
					pw, want = c.identifier, localaccount.ProblemSameAsIdentifier
				}
				if e := wantCode(t, submit(pw), localaccount.CodePasswordRejected); len(e.Problems) != 1 || e.Problems[0].Problem != want {
					t.Fatalf("第 %d 次 (%q): %+v", i+1, pw, e.Problems)
				}
			}
			if err := submit("a perfectly fine passphrase"); err != nil {
				t.Fatalf("换了好口令, 码却已经用废: %v", err)
			}
		})
	}
}

// 来源已被限的请求不再去查泄露库 (在线检查是一次外部请求)。
func TestPrecheck_被限的来源不查泄露库(t *testing.T) {
	checker := &leakedPrefix{}
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Password.Breach = checker })
	for range h.a.ThrottleRules().SourceThreshold {
		_, _ = h.recover("nobody@example.com", "000000", strongPassword)
	}
	before := checker.checks.Load()
	_, err := h.recover("nobody@example.com", "000000", strongPassword)
	wantCode(t, err, localaccount.CodeThrottled)
	_, err = h.a.Registration.AcceptSetup(context.Background(), localaccount.SetupAcceptance{Identifier: "nobody", Code: "AAAA", Password: strongPassword})
	wantCode(t, err, localaccount.CodeThrottled)
	if n := checker.checks.Load() - before; n != 0 {
		t.Errorf("被限的请求查了 %d 次泄露库", n)
	}
}
