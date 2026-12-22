package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// leavingEraser 停用做完的那一刻用户关掉页面 (请求的 ctx 取消)。
type leavingEraser struct {
	account.Eraser
	leave context.CancelFunc
}

func (e leavingEraser) MarkDeleting(ctx context.Context, id account.UserID) error {
	err := e.Eraser.MarkDeleting(ctx, id)
	e.leave()
	return err
}

// 停用之后关掉页面: 本地数据、用户行、应用的业务数据照样删完, 事件也照样交到应用手里 (ctx 没有取消)。
func TestDeletion_停用之后关掉页面也做完(t *testing.T) {
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	live := map[audit.Kind]bool{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Eraser = leavingEraser{Eraser: c.Eraser, leave: leave}
		observe := c.Events
		c.Events = func(ctx context.Context, e audit.Event) {
			if e.Kind == audit.AccountDeleted || e.Kind == audit.AccountDeletionFailed {
				live[e.Kind] = ctx.Err() == nil
			}
			observe(ctx, e)
		}
	})
	id, _ := h.deletable()
	var afterErr error = context.Canceled
	if _, err := h.a.Deletion.Delete(ctx, h.proof(id), localaccount.DeleteHooks{
		After: func(ctx context.Context, _ account.UserID) error { afterErr = ctx.Err(); return nil },
	}); err != nil {
		t.Fatalf("注销停在半路: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("请求没有取消: 这条测试没测到要测的")
	}
	if h.dir.exists(id) || afterErr != nil || !live[audit.AccountDeleted] {
		t.Errorf("用户还在 %v; After 的 ctx %v; 做完的事件拿到没取消的 ctx: %v", h.dir.exists(id), afterErr, live[audit.AccountDeleted])
	}
}
