package localaccount_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 通知矩阵 (第一阶段的全部种类): 每一种由对应的操作触发、发到对的地址 (改邮箱发旧地址); 能关的关得掉;
// 不可关的 (找回完成、邮箱改了, 以及「加」一种登录方式的: 绑定了上游、设了口令 (凭设定码设第一个口令)、第二阶段的两种)
// 在构造时就关不掉。
func TestNotify_矩阵(t *testing.T) {
	ctx := context.Background()
	type trigger func(t *testing.T, h *harness) (to string)
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	matrix := map[messages.Notice]trigger{
		messages.NoticeExistingAccount: func(t *testing.T, h *harness) string {
			h.user("alice", "alice@example.com", strongPassword)
			must(t, h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "newbie", Email: "alice@example.com"}))
			return "alice@example.com"
		},
		messages.NoticeEmailChanged: func(t *testing.T, h *harness) string {
			id := h.user("alice", "old@example.com", strongPassword)
			must(t, h.a.Identifiers.StartEmailChange(ctx, h.proof(id), "new@example.org"))
			_, err := h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: h.codeFor("new@example.org")})
			must(t, err)
			return "old@example.com"
		},
		messages.NoticePasswordChanged: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			_, err := h.change(id, strongPassword, "a brand new passphrase", "")
			must(t, err)
			return "alice@example.com"
		},
		messages.NoticePasswordSet: func(t *testing.T, h *harness) string {
			id := h.dir.add("bob", "bob@example.com", true, "")
			code, err := localaccount.IssueSetupCodeForTest(ctx, h.a, id)
			must(t, err)
			_, err = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "bob", Code: code, Password: strongPassword})
			must(t, err)
			return "bob@example.com"
		},
		messages.NoticePasswordRemoved: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			h.dir.link(id, "up", "s-1")
			must(t, h.a.Password.Remove(ctx, h.proof(id)))
			return "alice@example.com"
		},
		messages.NoticeRecoveryCompleted: func(t *testing.T, h *harness) string {
			h.user("alice", "alice@example.com", strongPassword)
			must(t, h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}))
			_, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: h.codeFor("alice@example.com"), NewPassword: "a brand new passphrase"})
			must(t, err)
			return "alice@example.com"
		},
		messages.NoticeSetupIssued: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			_, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn})
			must(t, err)
			return "alice@example.com"
		},
		messages.NoticeIdentityLinked: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			must(t, h.a.Methods.LinkUpstream(ctx, h.proof(id), localaccount.UpstreamIdentity{Provider: "up", Subject: "s-1"}))
			return "alice@example.com"
		},
		messages.NoticeIdentityUnlinked: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			h.dir.link(id, "up", "s-1")
			must(t, h.a.Methods.UnlinkUpstream(ctx, h.proof(id), "up", "s-1"))
			return "alice@example.com"
		},
		messages.NoticeAccountDeleted: func(t *testing.T, h *harness) string {
			id := h.user("alice", "alice@example.com", strongPassword)
			_, err := h.a.Deletion.Delete(ctx, h.proof(id), localaccount.DeleteHooks{})
			must(t, err)
			return "alice@example.com"
		},
	}
	secondStage := []messages.Notice{
		messages.NoticeSecondFactorEnabled, messages.NoticeSecondFactorDisabled, messages.NoticeSecondFactorReset,
		messages.NoticeRecoveryCodesRegenerated, messages.NoticePasskeyAdded, messages.NoticePasskeyRemoved,
	}
	sent := func(h *harness, n messages.Notice) []string {
		h.wait()
		var to []string
		for _, m := range h.box.all() {
			if m.Notice == n {
				to = append(to, m.To)
			}
		}
		return to
	}
	for _, n := range messages.AllNotices() {
		trig, ok := matrix[n]
		if !ok {
			if !slices.Contains(secondStage, n) {
				t.Errorf("通知 %s 没有触发它的测试", n)
			}
			continue
		}
		t.Run(string(n), func(t *testing.T) {
			h := newHarness(t)
			if to := trig(t, h); !slices.Equal(sent(h, n), []string{to}) {
				t.Fatalf("应发给 %s 一封, 实际 %v", to, sent(h, n))
			}
			if localaccount.NoticeMandatory(n) {
				_, err := localaccount.NewAccounts(localaccount.Config{Users: newDirectory(), Policy: localaccount.Policy{Notify: localaccount.NotifyPolicy{Off: []messages.Notice{n}}}})
				if !errors.Is(err, localaccount.CodeMisconfigured) {
					t.Fatalf("不可关的通知关掉了: %v", err)
				}
				return
			}
			off := newHarness(t, func(c *localaccount.Config) { c.Policy.Notify.Off = []messages.Notice{n} })
			trig(t, off)
			if got := sent(off, n); len(got) != 0 {
				t.Fatalf("关掉之后还发了: %v", got)
			}
		})
	}
	for _, n := range []messages.Notice{messages.NoticeSecondFactorEnabled, messages.NoticePasskeyAdded} {
		if !localaccount.NoticeMandatory(n) {
			t.Errorf("第二阶段「加」一种方式的通知 %s 应不可关", n)
		}
	}
}
