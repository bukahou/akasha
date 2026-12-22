package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 清理: 过了保留期的才删; 计数要留过它还起作用的最长窗口 (退避、码的累计失败、发码的窗口) 再加 1 天。
func TestPurgeExpired(t *testing.T) {
	h, _ := newSessionHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.signIn("alice", "wrong password!"); err == nil {
		t.Fatal("错的口令登进去了")
	}
	if _, err := localaccount.IssueSetupCodeForTest(ctx, h.a, id); err != nil {
		t.Fatal(err)
	}
	h.start(id)
	if _, err := h.a.Admin.RevokeEveryone(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	// 一天之后: 设定码 (24 小时) 刚过期还在保留期, 计数还要留着, 会话没过期
	h.clk.advance(25 * time.Hour)
	r, err := h.a.PurgeExpired(ctx)
	if err != nil || r != (localaccount.PurgeReport{}) {
		t.Fatalf("一天之后什么都不该删: %+v (%v)", r, err)
	}
	// 三天之后: 码与计数都过了保留期
	h.clk.advance(48 * time.Hour)
	r, err = h.a.PurgeExpired(ctx)
	if err != nil || r.Codes == 0 || r.Counters == 0 || r.Sessions != 0 || r.Epochs != 0 {
		t.Fatalf("三天之后: %+v (%v)", r, err)
	}
	// 会话过期 (30 天) 再加 7 天; 纪元在会话最长的总时长 (90 天) 之后再加 1 天
	h.clk.advance(40 * 24 * time.Hour)
	if r, err = h.a.PurgeExpired(ctx); err != nil || r.Sessions != 1 || r.Epochs != 0 {
		t.Fatalf("四十天之后: %+v (%v)", r, err)
	}
	h.clk.advance(60 * 24 * time.Hour)
	if r, err = h.a.PurgeExpired(ctx); err != nil || r.Epochs != 1 {
		t.Fatalf("一百天之后: %+v (%v)", r, err)
	}
}

func TestRunMaintenance_启动先清一轮_取消即返回(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := localaccount.IssueSetupCodeForTest(ctx, h.a, id); err != nil {
		t.Fatal(err)
	}
	h.clk.advance(72 * time.Hour)
	done := make(chan error, 1)
	go func() { done <- h.a.RunMaintenance(ctx) }()
	deadline := time.After(5 * time.Second)
	for {
		if _, _, found, _ := h.codes.FindPendingCode(context.Background(), "setup_password", string(id)); !found {
			break
		}
		select {
		case <-deadline:
			t.Fatal("启动后没有先清一轮")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("取消时应返回 nil: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消之后没有返回")
	}
}
