package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// EngineHooks: 交给 Engine 的口令计数、清本地数据、绑定与解绑的通知, 与本模块自己的入口同一套规则。
func TestEngineHooks(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	hooks := h.a.EngineHooks()
	id := h.user("alice", "alice@example.com", strongPassword)
	if n, err := hooks.SignInMethods(ctx, id); err != nil || n != 1 {
		t.Fatalf("有口令的账号: (%d, %v), 期望 1", n, err)
	}
	other := h.dir.add("bob", "bob@example.com", true, "")
	if n, err := hooks.SignInMethods(ctx, other); err != nil || n != 0 {
		t.Fatalf("没有口令的账号: (%d, %v), 期望 0", n, err)
	}

	hooks.MethodsChanged(ctx, id, account.UpstreamLinked)
	hooks.MethodsChanged(ctx, id, account.UpstreamUnlinked)
	h.wait()
	if got := len(h.box.all()); got != 2 {
		t.Errorf("绑定与解绑各发一封, 发了 %d 封", got)
	}

	if err := hooks.EraseLocalData(ctx, id); err != nil {
		t.Fatal(err)
	}
	if n, err := hooks.SignInMethods(ctx, id); err != nil || n != 0 {
		t.Errorf("清掉本地数据之后还有 %d 条口令 (%v)", n, err)
	}
}
