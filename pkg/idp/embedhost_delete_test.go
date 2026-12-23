package idp_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

var errInjected = errors.New("注入的失败")

// fault 这一步该不该失败 (h.failStep)。
func (h *embeddedHost) fault(step account.DeletionStep) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failStep == string(step) {
		return errInjected
	}
	return nil
}

func (h *embeddedHost) setFault(step account.DeletionStep) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failStep = string(step)
}

// faultyEraser 应用的停用与删人 (可以让某一步失败)。
type faultyEraser struct{ h *embeddedHost }

func (f faultyEraser) MarkDeleting(ctx context.Context, userID account.UserID) error {
	if err := f.h.fault(account.DeletionDisable); err != nil {
		return err
	}
	return f.h.accounts.MarkDeleting(ctx, userID)
}

func (f faultyEraser) DeleteUser(ctx context.Context, userID account.UserID) error {
	if err := f.h.fault(account.DeletionDeleteUser); err != nil {
		return err
	}
	return f.h.accounts.DeleteUser(ctx, userID)
}

type faultyGrants struct{ h *embeddedHost }

func (f faultyGrants) EraseUserGrants(ctx context.Context, userID account.UserID) error {
	if err := f.h.fault(account.DeletionGrants); err != nil {
		return err
	}
	return f.h.records.EraseUserGrants(ctx, userID)
}

// engineDeletionSteps Engine 的注销跑的步骤 (账号只经上游登录建, 没有本地数据那一步)。
func engineDeletionSteps() []account.DeletionStep {
	return slices.DeleteFunc(account.AllDeletionSteps(), func(s account.DeletionStep) bool { return s == account.DeletionLocalData })
}

func (h *embeddedHost) revokeUpstream(_ context.Context, _ account.UserID, ids []account.FederatedIdentity) error {
	if err := h.fault(account.DeletionUpstream); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.revoked = append(h.revoked, ids)
	if h.onRevoke != nil {
		h.onRevoke()
	}
	return nil
}

// onRevokeUpstream 撤销上游授权那一步做完时调 f。
func (h *embeddedHost) onRevokeUpstream(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onRevoke = f
}

func (h *embeddedHost) deletionHooks(calls *[]string) account.DeleteHooks {
	return account.DeleteHooks{
		Before: func(context.Context, account.UserID) error {
			*calls = append(*calls, "before")
			return h.fault(account.DeletionBefore)
		},
		After: func(context.Context, account.UserID) error {
			*calls = append(*calls, "after")
			return h.fault(account.DeletionAfter)
		},
	}
}

func TestEmbedded_注销(t *testing.T) {
	h := startEmbeddedHost(t)
	ctx := t.Context()

	t.Run("注销: 各步走完; 协议状态清掉、稳定键进墓碑; 再用同一个上游登录 sub 不同", func(t *testing.T) {
		dave := testUser("dave")
		h.signInAs(t, newJarBrowser(t), dave)
		daveID := h.ownerOf(t, dave.Key)
		u, _ := h.accounts.GetUserByID(ctx, daveID)
		oldSub := h.subFor(t, daveID)
		if got, _ := h.records.LookupPairwiseSub(ctx, h.target.Login.ID, oldSub); got != daveID {
			t.Fatalf("注销之前 pairwise 映射: %q", got)
		}
		var calls []string
		report, err := h.engine.DeleteAccount(ctx, idp.Authenticated{UserID: daveID, At: time.Now()}, h.deletionHooks(&calls))
		if err != nil {
			t.Fatalf("注销: %v", err)
		}
		if want := engineDeletionSteps(); !slices.Equal(report.Completed, want) {
			t.Errorf("做完的步骤 %v, 期望 %v", report.Completed, want)
		}
		if got, _ := h.accounts.GetUserByID(ctx, daveID); got != nil {
			t.Error("用户还在")
		}
		if got := h.ownerOf(t, dave.Key); got != "" {
			t.Error("上游身份关联还在")
		}
		if got, _ := h.records.LookupPairwiseSub(ctx, h.target.Login.ID, oldSub); got != "" {
			t.Errorf("pairwise 映射还在: %q", got)
		}
		if buried, _ := h.records.StableKeyBuried(ctx, account.StableKeyDigest(u.InternalID)); !buried {
			t.Error("稳定键没进墓碑")
		}
		h.mu.Lock()
		revoked := h.revoked[len(h.revoked)-1]
		h.mu.Unlock()
		if len(revoked) != 1 || revoked[0].Subject != dave.Key {
			t.Errorf("上游撤销收到 %+v", revoked)
		}
		if !h.hasEvent(audit.AccountDeleted, daveID) || !h.hasEvent(audit.AccountDeletionStarted, daveID) {
			t.Error("没有 account.deletion_started / account.deleted 事件")
		}
		// 同一个上游身份再来登录: 新账号, 稳定键改用随机值, sub 与已注销的不同
		h.signInAs(t, newJarBrowser(t), dave)
		again := h.ownerOf(t, dave.Key)
		if again == "" || again == daveID {
			t.Fatalf("再登录进了 %q", again)
		}
		if h.subFor(t, again) == oldSub {
			t.Fatal("新账号的 sub 与已注销的相同: 下游里已注销账号的数据会连到新账号上")
		}
	})

	t.Run("注销: 每一步失败之后再调一次都能走完", func(t *testing.T) {
		for _, step := range engineDeletionSteps() {
			erin := testUser("erin-" + string(step))
			h.signInAs(t, newJarBrowser(t), erin)
			id := h.ownerOf(t, erin.Key)
			h.setFault(step)
			var calls []string
			_, err := h.engine.AdminDeleteAccount(ctx, id, h.deletionHooks(&calls))
			var de *account.DeletionError
			switch {
			case step == account.DeletionBefore:
				if !errors.Is(err, errInjected) || errors.As(err, &de) {
					t.Errorf("%s: %v, 期望应用的否决原样交还", step, err)
				}
				if u, _ := h.accounts.GetUserByID(ctx, id); !u.Usable() {
					t.Errorf("%s: 否决之后账号被停用了", step)
				}
			case !errors.As(err, &de) || de.Step != step:
				t.Errorf("%s: %v, 期望停在这一步", step, err)
			}
			if !h.hasFailedStep(id, step) {
				t.Errorf("%s: 没有 account.deletion_failed (Reason = 步骤)", step)
			}
			// 停用 (第 3 步) 成功之后任何一步失败, 账号都已经不能用了
			if step != account.DeletionBefore && step != account.DeletionDisable {
				if u, _ := h.accounts.GetUserByID(ctx, id); u.Usable() {
					t.Errorf("%s: 中途失败的账号还能用", step)
				}
			}
			h.setFault("")
			if _, err := h.engine.AdminDeleteAccount(ctx, id, h.deletionHooks(&calls)); err != nil {
				t.Errorf("%s: 再调一次: %v", step, err)
			}
			if u, _ := h.accounts.GetUserByID(ctx, id); u != nil {
				t.Errorf("%s: 再调一次之后用户还在", step)
			}
		}
	})

	t.Run("注销: 要近期认证; 管理员删人免", func(t *testing.T) {
		frank := testUser("frank")
		h.signInAs(t, newJarBrowser(t), frank)
		id := h.ownerOf(t, frank.Key)
		stale := idp.Authenticated{UserID: id, At: time.Now().Add(-idp.DefaultReauthWindow - time.Minute)}
		if _, err := h.engine.DeleteAccount(ctx, stale, account.DeleteHooks{}); !errors.Is(err, idp.ErrReauthenticate) {
			t.Errorf("不够近的认证: %v", err)
		}
		if u, _ := h.accounts.GetUserByID(ctx, id); !u.Usable() {
			t.Error("被拒的注销动了账号")
		}
		if _, err := h.engine.AdminDeleteAccount(ctx, id, account.DeleteHooks{}); err != nil {
			t.Errorf("管理员删人: %v", err)
		}
	})
}

func (h *embeddedHost) hasFailedStep(userID account.UserID, step account.DeletionStep) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.events {
		if e.Kind == audit.AccountDeletionFailed && e.UserID == userID && e.Reason == string(step) {
			return true
		}
	}
	return false
}

// 应用的账号存储把「正在注销」的用户当成不存在 (不守 account.Eraser 的约定) 时, 稳定键照样进墓碑: 在停用之前读用户。
func TestEmbedded_注销不靠正在注销的用户读得到(t *testing.T) {
	ctx := t.Context()
	hidden := &hiddenUsers{ids: map[account.UserID]bool{}}
	h := startEmbeddedHost(t, func(h *embeddedHost, c *idp.Config) {
		c.Accounts = hidingStore{Store: h.accounts, hidden: hidden}
		c.Deletion.Eraser = hidingEraser{Eraser: c.Deletion.Eraser, hidden: hidden}
	})
	gina := testUser("gina")
	h.signInAs(t, newJarBrowser(t), gina)
	id := h.ownerOf(t, gina.Key)
	u, err := h.accounts.GetUserByID(ctx, id)
	if err != nil || u == nil {
		t.Fatal(err)
	}
	if _, err := h.engine.AdminDeleteAccount(ctx, id, account.DeleteHooks{}); err != nil {
		t.Fatalf("注销: %v", err)
	}
	if !hidden.has(id) {
		t.Fatal("对照: 停用之后存储没有把用户藏起来")
	}
	if buried, err := h.records.StableKeyBuried(ctx, account.StableKeyDigest(u.InternalID)); err != nil || !buried {
		t.Errorf("稳定键没进墓碑 (%v)", err)
	}
}

// hiddenUsers 停用过的用户 (hidingStore 读不到它们)。
type hiddenUsers struct {
	mu  sync.Mutex
	ids map[account.UserID]bool
}

func (h *hiddenUsers) add(id account.UserID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ids[id] = true
}

func (h *hiddenUsers) has(id account.UserID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ids[id]
}

// hidingStore 停用之后 GetUserByID 返回 nil 的账号存储 (不守约定的实现)。
type hidingStore struct {
	account.Store
	hidden *hiddenUsers
}

func (s hidingStore) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	if s.hidden.has(id) {
		return nil, nil
	}
	return s.Store.GetUserByID(ctx, id)
}

// hidingEraser 停用时记下这个用户。
type hidingEraser struct {
	account.Eraser
	hidden *hiddenUsers
}

func (e hidingEraser) MarkDeleting(ctx context.Context, id account.UserID) error {
	if err := e.Eraser.MarkDeleting(ctx, id); err != nil {
		return err
	}
	e.hidden.add(id)
	return nil
}
