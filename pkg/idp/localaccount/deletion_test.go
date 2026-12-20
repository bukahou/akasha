package localaccount_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// flakyEpochs 推进纪元失败一次 (注销第 4 步的故障)。
type flakyEpochs struct {
	*memstore.Epochs
	fail bool
}

func (e *flakyEpochs) AdvanceEpoch(ctx context.Context, key string, at time.Time) error {
	if e.fail {
		e.fail = false
		return errStoreDown
	}
	return e.Epochs.AdvanceEpoch(ctx, key, at)
}

// deletable 一个配齐了「要清的东西」的账号: 口令、两条会话、一个待用的设定码、一个上游身份。
func (h *harness) deletable() (account.UserID, string) {
	h.t.Helper()
	id := h.user("alice", "alice@example.com", strongPassword)
	h.session(id, "one")
	h.session(id, "two")
	h.dir.link(id, "up", "s-1")
	code, err := localaccount.IssueSetupCodeForTest(context.Background(), h.a, id)
	if err != nil {
		h.t.Fatal(err)
	}
	return id, code
}

func TestDeletion_自助注销(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id, code := h.deletable()
	var after []account.UserID
	hooks := localaccount.DeleteHooks{After: func(_ context.Context, uid account.UserID) error { after = append(after, uid); return nil }}
	stale := h.proof(id)
	h.clk.advance(11 * time.Minute)
	if _, err := h.a.Deletion.Delete(ctx, stale, hooks); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("凭证不够新: %v", err)
	}
	report, err := h.a.Deletion.Delete(ctx, h.proof(id), hooks)
	if err != nil {
		t.Fatal(err)
	}
	want := []account.DeletionStep{account.DeletionDisable, account.DeletionLocalData, account.DeletionDeleteUser, account.DeletionAfter}
	if !slices.Equal(report.Completed, want) || !slices.Equal(after, []account.UserID{id}) {
		t.Fatalf("步骤: %v, After: %v", report.Completed, after)
	}
	if h.dir.exists(id) {
		t.Fatal("用户行还在")
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Fatalf("会话还在: %d 条", len(list))
	}
	if _, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); !ok {
		t.Fatal("没推进纪元")
	}
	if _, _, found, _ := h.codes.FindPendingCode(ctx, string(messages.PurposeSetupPassword), string(id)); found {
		t.Fatalf("待用的码还在 (%s)", code)
	}
	for _, k := range []audit.Kind{audit.AccountDeletionStarted, audit.AccountDeleted} {
		if !h.ev.has(k) {
			t.Errorf("没有 %s", k)
		}
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticeAccountDeleted {
		t.Fatalf("注销完成的通知 (发到注销之前的已验证邮箱): %+v", m)
	}
	// 只有第三方登录的账号也能注销 (凭证来自上游)
	up := h.dir.add("bob", "", false, "")
	h.dir.link(up, "up", "s-2")
	proof := localaccount.Authentication{UserID: up, At: h.clk.now(), Methods: []localaccount.MethodKind{localaccount.MethodUpstream}, Level: localaccount.AssuranceAAL1}
	if _, err := h.a.Deletion.Delete(ctx, proof, localaccount.DeleteHooks{}); err != nil || h.dir.exists(up) {
		t.Fatalf("只有第三方登录的账号注销: %v", err)
	}
	if ev, ok := h.ev.find(audit.NotifySkipped); !ok || ev.Reason != string(messages.NoticeAccountDeleted) {
		t.Fatalf("没有已验证邮箱的账号: 通知留痕 %+v", ev)
	}
}

// 每一步失败: 停下、发带步骤的事件、返回错误; 第 3 步 (停用) 之后失败的账号已经登录不了; 再调一次从头走完。
func TestDeletion_每一步失败后重跑(t *testing.T) {
	steps := []account.DeletionStep{account.DeletionDisable, account.DeletionLocalData, account.DeletionDeleteUser, account.DeletionAfter}
	for _, failAt := range steps {
		t.Run(string(failAt), func(t *testing.T) {
			var epochs *flakyEpochs
			h := newHarness(t, func(c *localaccount.Config) {
				epochs = &flakyEpochs{Epochs: memstore.NewEpochs()}
				c.Epochs = epochs
			})
			ctx := localaccount.WithActor(context.Background(), "admin-1")
			id, _ := h.deletable()
			afterFails := failAt == account.DeletionAfter
			hooks := localaccount.DeleteHooks{After: func(context.Context, account.UserID) error {
				if afterFails {
					afterFails = false
					return errors.New("业务数据没删掉 (测试注入)")
				}
				return nil
			}}
			switch failAt {
			case account.DeletionDisable:
				h.dir.failMark = true
			case account.DeletionLocalData:
				epochs.fail = true
			case account.DeletionDeleteUser:
				h.dir.failDelete = true
			}
			_, err := h.a.Admin.DeleteAccount(ctx, id, hooks)
			var de *localaccount.DeletionError
			if !errors.As(err, &de) || de.Step != failAt || !errors.Is(err, localaccount.CodeLookupUnavailable) {
				t.Fatalf("应停在 %s: %v", failAt, err)
			}
			if ev, ok := h.ev.find(audit.AccountDeletionFailed); !ok || ev.Reason != string(failAt) || ev.Actor != "admin-1" {
				t.Fatalf("account.deletion_failed: %+v", ev)
			}
			if failAt != account.DeletionDisable && h.dir.exists(id) {
				if _, err := h.signIn("alice", strongPassword); err == nil {
					t.Fatal("停用之后中途失败的账号还能登录")
				}
			}
			if _, err := h.a.Admin.DeleteAccount(ctx, id, hooks); err != nil {
				t.Fatalf("重跑: %v", err)
			}
			if h.dir.exists(id) || !h.ev.has(audit.AccountDeleted) {
				t.Fatal("重跑之后应删干净")
			}
		})
	}
}

// 应用的 Before 否决: 它的错误原样交还, 什么都没动。
func TestDeletion_应用否决(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id, _ := h.deletable()
	errLastAdmin := errors.New("至少要留一个管理员")
	_, err := h.a.Deletion.Delete(ctx, h.proof(id), localaccount.DeleteHooks{Before: func(context.Context, account.UserID) error { return errLastAdmin }})
	if !errors.Is(err, errLastAdmin) {
		t.Fatalf("否决的错误应原样交还: %v", err)
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 2 {
		t.Fatal("否决之后动了会话")
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Eraser = nil })
	if _, err := none.a.Admin.DeleteAccount(ctx, id, localaccount.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("没配 Eraser: %v", err)
	}
}

// 只清库自己那部分 (应用其余自己做): 会话、纪元、口令、待用的码; 用户行与上游身份不动。
func TestDeletion_EraseLocalData(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Eraser = nil })
	ctx := context.Background()
	id, code := h.deletable()
	if err := h.a.Deletion.EraseLocalData(ctx, id); err != nil {
		t.Fatal(err)
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Fatal("会话还在")
	}
	if h.dir.password(id).Hash != "" {
		t.Fatal("口令还在")
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice", Code: code, Password: strongPassword}); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("待用的设定码还能用: %v", err)
	}
	if !h.dir.exists(id) {
		t.Fatal("EraseLocalData 不该删用户行")
	}
	if err := h.a.Deletion.EraseLocalData(ctx, id); err != nil {
		t.Fatalf("幂等: %v", err)
	}
}
