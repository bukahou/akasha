package idp_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// 停用之后用户关掉页面: 协议状态、上游授权、用户行照样清完。撤销上游授权的那一步之后取消请求也一样。
func TestEmbedded_注销停用之后关掉页面也做完(t *testing.T) {
	live := map[audit.Kind]bool{} // 事件交到观察者手里时 ctx 还没取消
	h := startEmbeddedHost(t, func(h *embeddedHost, c *idp.Config) {
		c.Events = func(ctx context.Context, e audit.Event) {
			h.recordEvent(ctx, e)
			h.mu.Lock()
			defer h.mu.Unlock()
			live[e.Kind] = ctx.Err() == nil
		}
	})
	user := testUser("leaver")
	h.signInAs(t, newJarBrowser(t), user)
	id := h.ownerOf(t, user.Key)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	h.onRevokeUpstream(leave)
	var calls []string
	hooks := h.deletionHooks(&calls)
	if _, err := h.engine.DeleteAccount(ctx, idp.Authenticated{UserID: id, At: time.Now()}, hooks); err != nil {
		t.Fatalf("注销停在半路: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("请求没有取消: 这条测试没测到要测的")
	}
	if got, err := h.accounts.GetUserByID(t.Context(), id); err != nil || got != nil || len(calls) != 2 {
		t.Errorf("用户 (%v, %v), 应用的钩子 %v; 期望删掉, Before 与 After 都调过", got, err, calls)
	}
	if !live[audit.AccountDeleted] {
		t.Error("注销做完的事件没有发, 或交给观察者的 ctx 已经取消")
	}
}
