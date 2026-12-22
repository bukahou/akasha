package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 发码之后口令换过 (不论从哪条路): 手上的设定码作废, 与码不对同一个回答, 新口令、事件、信都不动。管理员重发的码照样能用。
// 对照 (码仍有效的): 口令没动过见 TestAcceptSetup, 发码时一并去掉旧口令 (RevokeNow) 见 TestAdmin_IssueSetupCode_发信与立即作废。
func TestSetup_发码之后口令换过(t *testing.T) {
	const changed, late = "a brand new passphrase", "yet another passphrase"
	ctx := context.Background()
	for name, tc := range map[string]struct {
		noPassword bool // 发码时账号还没有口令 (邀请)
		change     func(t *testing.T, h *harness, id account.UserID)
	}{
		"本人改口令": {change: func(t *testing.T, h *harness, id account.UserID) {
			if _, err := h.change(id, strongPassword, changed, ""); err != nil {
				t.Fatal(err)
			}
		}},
		"本人用邮箱找回": {change: func(t *testing.T, h *harness, id account.UserID) {
			if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
				t.Fatal(err)
			}
			step, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: h.codeFor("alice@example.com"), NewPassword: changed})
			mustDone(t, step, err, id)
		}},
		"发码时没有口令, 之后应用自己写了一个": {noPassword: true, change: func(t *testing.T, h *harness, id account.UserID) {
			hash, err := localaccount.HashPasswordForTest(ctx, h.a, changed)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.dir.SavePassword(ctx, id, localaccount.PasswordRecord{Hash: hash, ChangedAt: h.clk.now()}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			var id account.UserID
			req := localaccount.SetupRequest{Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn}
			if tc.noPassword {
				id, req.Reason = h.dir.add("alice", "alice@example.com", true, ""), localaccount.SetupInvite
			} else {
				id = h.user("alice", "alice@example.com", strongPassword)
			}
			req.UserID = id
			issue := func() *localaccount.SetupCode {
				t.Helper()
				out, err := h.a.Admin.IssueSetupCode(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			old := issue()
			h.wait() // 「管理员发起了重置」的通知先投递完: 与之后的信不抢先后
			tc.change(t, h, id)
			h.wait()
			stored, sent := h.dir.password(id), len(h.box.all())
			h.ev.reset()

			_, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: old.Identifier, Code: old.Code, Password: late})
			if !errors.Is(err, localaccount.CodeInvalidCode) {
				t.Fatalf("口令换过之后旧的设定码: %v, 期望 invalid_code", err)
			}
			h.wait()
			if h.dir.password(id) != stored {
				t.Fatal("旧的设定码换掉了新口令")
			}
			if h.ev.has(audit.SetupCodeAccepted) || h.ev.has(audit.SessionRevoked) || len(h.box.all()) != sent {
				t.Fatalf("被拒时什么都不做: 事件 %v, 信 %d → %d", h.ev.kinds(), sent, len(h.box.all()))
			}

			h.clk.advance(time.Minute)
			again := issue()
			step, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: again.Identifier, Code: again.Code, Password: late})
			mustDone(t, step, err, id)
		})
	}
}
