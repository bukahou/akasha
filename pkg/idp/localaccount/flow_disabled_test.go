package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 流程走到一半账号被停用 (封禁): 完成待办、近期认证都不再交出认证结果 (应用据它建会话), 也不写口令。
func TestFlow_中途停用的账号走不完(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return []localaccount.RequiredAction{"accept_terms"}, nil
		}
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	step, err := h.signIn("alice", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction {
		t.Fatalf("期望待办: %+v %v", step, err)
	}
	h.dir.setEnabled(id, false)
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.ActionCompleted("accept_terms")); localaccount.CodeOf(err) != localaccount.CodeAccountDisabled {
		t.Fatalf("封禁之后完成待办: %v", err)
	}

	// 「必须改口令」: 停用之后交新口令, 什么都不写
	h.dir.setEnabled(id, true)
	h.dir.setMustChange(id)
	step, err = h.signIn("alice", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction {
		t.Fatalf("期望必须改口令: %+v %v", step, err)
	}
	before := h.dir.password(id).Hash
	h.dir.setEnabled(id, false)
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("a brand new passphrase")); localaccount.CodeOf(err) != localaccount.CodeAccountDisabled {
		t.Fatalf("封禁之后交新口令: %v", err)
	}
	if h.dir.password(id).Hash != before {
		t.Fatal("停用的账号被写了口令")
	}

	// 近期认证同理
	h.dir.setEnabled(id, true)
	stale := h.proof(id)
	h.clk.advance(time.Hour)
	su, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: stale})
	if err != nil {
		t.Fatal(err)
	}
	h.dir.setEnabled(id, false)
	if _, err := h.a.StepUp.WithPassword(ctx, localaccount.PasswordStepUp{Flow: su.Flow, Password: strongPassword}); localaccount.CodeOf(err) != localaccount.CodeAccountDisabled {
		t.Fatalf("封禁之后完成近期认证: %v", err)
	}
}
