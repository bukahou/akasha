package sociallogin

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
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

// 停用之后关掉页面: 照样做完, 事件也照样交到应用手里 (观察者拿到的 ctx 没有取消, 写得进审计表)。
func TestDeleteAccount_停用之后关掉页面也做完(t *testing.T) {
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	var (
		mu   sync.Mutex
		seen []string
	)
	h := newHarness(t, func(h *harness, c *Config) {
		c.Deletion.Eraser = leavingEraser{Eraser: h.accounts, leave: leave}
		c.Events = func(ctx context.Context, e audit.Event) {
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() == nil {
				seen = append(seen, string(e.Kind))
			}
		}
	})
	user := newUser("leave-")
	who := h.signedIn(t, user)
	seen = nil
	log := &hookLog{}
	if _, err := h.social.DeleteAccount(ctx, who, log.hooks()); err != nil {
		t.Fatalf("注销停在半路: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("请求没有取消: 这条测试没测到要测的")
	}
	if !h.gone(t, who.UserID, user) || !slices.Equal(log.after, []account.UserID{who.UserID}) {
		t.Errorf("用户还在, 或应用的业务数据没删 (After %v)", log.after)
	}
	if want := []string{string(audit.AccountDeletionStarted), string(audit.AccountDeleted)}; !slices.Equal(seen, want) {
		t.Errorf("拿到没取消的 ctx 的事件 %v, 期望 %v", seen, want)
	}
}
