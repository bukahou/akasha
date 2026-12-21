package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// pairedWithEngine 用法 ③ 的装配: 注销由 Engine 编排, 不给本模块 Eraser。
func pairedWithEngine(c *localaccount.Config) {
	c.PairedWithEngine = true
	c.Eraser = nil
}

// EngineHooks: 交给 Engine 的口令计数、清本地数据、绑定与解绑的通知, 与本模块自己的入口同一套规则。
func TestEngineHooks(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, pairedWithEngine)
	hooks, err := h.a.EngineHooks()
	if err != nil {
		t.Fatal(err)
	}
	if hooks.ReauthWindow != 10*time.Minute {
		t.Errorf("近期认证窗口 %s, 期望本模块解析后的 10 分钟", hooks.ReauthWindow)
	}
	if custom, err := newHarness(t, pairedWithEngine, func(c *localaccount.Config) { c.Policy.ReauthWindow = 25 * time.Minute }).a.EngineHooks(); err != nil ||
		custom.ReauthWindow != 25*time.Minute {
		t.Errorf("配了 25 分钟: (%s, %v)", custom.ReauthWindow, err)
	}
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

// 与 Engine 一起内置之后, 本模块的注销入口不可用 (它只清本模块的数据, 不清协议状态、不留稳定键的墓碑): 回配置错误、
// 点名 Engine 的入口、什么都不动; 只清本地数据的 EraseLocalData 照旧可用。从用法 ① 升上来、仍把 Eraser 交给本模块的
// 装配, 构造时就失败; 没声明 PairedWithEngine 的拿不到 EngineHooks。
func TestPairedWithEngine_注销走Engine(t *testing.T) {
	ctx := context.Background()

	if _, err := tryHarness(t, func(c *localaccount.Config) { c.PairedWithEngine = true }); !errors.Is(err, localaccount.CodeMisconfigured) ||
		!strings.Contains(err.Error(), "Engine.DeleteAccount") {
		t.Errorf("PairedWithEngine 又给了 Eraser: %v, 期望配置错误并点名 Engine.DeleteAccount", err)
	}
	legacy := newHarness(t) // 用法 ① 的装配 (给了 Eraser)
	if _, err := legacy.a.EngineHooks(); !errors.Is(err, localaccount.CodeMisconfigured) || !strings.Contains(err.Error(), "PairedWithEngine") {
		t.Errorf("没声明 PairedWithEngine 也给出了 EngineHooks: %v", err)
	}

	h := newHarness(t, pairedWithEngine)
	id, _ := h.deletable()
	if _, err := h.a.Deletion.Delete(ctx, h.proof(id), localaccount.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) ||
		!strings.Contains(err.Error(), "Engine.DeleteAccount") {
		t.Errorf("自助注销: %v, 期望配置错误并点名 Engine.DeleteAccount", err)
	}
	if _, err := h.a.Admin.DeleteAccount(ctx, id, localaccount.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) ||
		!strings.Contains(err.Error(), "Engine.AdminDeleteAccount") {
		t.Errorf("管理员删人: %v, 期望配置错误并点名 Engine.AdminDeleteAccount", err)
	}
	if !h.dir.exists(id) || h.dir.password(id).Hash == "" || !h.dir.user(id).Enabled {
		t.Fatal("回了配置错误, 却动了账号 (停用、删口令或删人)")
	}
	if err := h.a.Deletion.EraseLocalData(ctx, id); err != nil {
		t.Fatalf("EraseLocalData: %v", err)
	}
	if h.dir.password(id).Hash != "" {
		t.Error("EraseLocalData 没去掉口令")
	}
}
