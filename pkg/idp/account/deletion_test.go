package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// eraserLog 记下每一步, failAt 那一步失败一次。
type eraserLog struct {
	calls  []string
	failAt account.DeletionStep
}

func (e *eraserLog) step(name account.DeletionStep) func(context.Context, account.UserID) error {
	return func(context.Context, account.UserID) error {
		e.calls = append(e.calls, string(name))
		if e.failAt == name {
			e.failAt = ""
			return errors.New("这一步失败 (测试注入)")
		}
		return nil
	}
}

func (e *eraserLog) MarkDeleting(ctx context.Context, id account.UserID) error {
	return e.step(account.DeletionDisable)(ctx, id)
}

func (e *eraserLog) DeleteUser(ctx context.Context, id account.UserID) error {
	return e.step(account.DeletionDeleteUser)(ctx, id)
}

func (e *eraserLog) deletion() (account.Deletion, account.DeleteHooks) {
	d := account.Deletion{
		Eraser: e, LocalData: e.step(account.DeletionLocalData), Grants: e.step(account.DeletionGrants),
		Upstream: e.step(account.DeletionUpstream),
	}
	return d, account.DeleteHooks{Before: e.step(account.DeletionBefore), After: e.step(account.DeletionAfter)}
}

func stepNames(steps []account.DeletionStep) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, string(s))
	}
	return out
}

func TestDeletion_顺序(t *testing.T) {
	e := &eraserLog{}
	d, hooks := e.deletion()
	var progress []account.DeletionStep
	d.Progress = func(_ context.Context, s account.DeletionStep) { progress = append(progress, s) }
	report, err := d.Run(context.Background(), "u1", hooks)
	if err != nil {
		t.Fatal(err)
	}
	want := stepNames(account.AllDeletionSteps())
	if !slices.Equal(e.calls, want) || !slices.Equal(stepNames(report.Completed), want) || !slices.Equal(stepNames(progress), want) {
		t.Fatalf("顺序: 调用 %v, 报告 %v, 进度 %v", e.calls, report.Completed, progress)
	}
	// 没给的步骤跳过 (用法 ①: 没有协议状态与上游)
	e2 := &eraserLog{}
	d2 := account.Deletion{Eraser: e2, LocalData: e2.step(account.DeletionLocalData)}
	report, err = d2.Run(context.Background(), "u1", account.DeleteHooks{})
	if err != nil || !slices.Equal(e2.calls, []string{"disable", "local_data", "delete_user"}) || len(report.Completed) != 3 {
		t.Fatalf("跳过没给的步骤: %v, %v (%v)", e2.calls, report, err)
	}
}

// 每一步失败: 停在那一步、带出步骤; 再跑一次从头走完 (每一步幂等)。Before 否决时什么都没动。
func TestDeletion_每一步失败后重跑(t *testing.T) {
	for _, failAt := range account.AllDeletionSteps() {
		t.Run(string(failAt), func(t *testing.T) {
			e := &eraserLog{failAt: failAt}
			d, hooks := e.deletion()
			report, err := d.Run(context.Background(), "u1", hooks)
			var de *account.DeletionError
			if !errors.As(err, &de) || de.Step != failAt {
				t.Fatalf("应停在 %s: %v", failAt, err)
			}
			i := slices.Index(account.AllDeletionSteps(), failAt)
			if !slices.Equal(stepNames(report.Completed), stepNames(account.AllDeletionSteps()[:i])) {
				t.Fatalf("做完的步骤: %v", report.Completed)
			}
			if !slices.Equal(e.calls, stepNames(account.AllDeletionSteps()[:i+1])) {
				t.Fatalf("失败之后还在往下走: %v", e.calls)
			}
			e.calls = nil
			if _, err := d.Run(context.Background(), "u1", hooks); err != nil || !slices.Equal(e.calls, stepNames(account.AllDeletionSteps())) {
				t.Fatalf("重跑: %v, %v", e.calls, err)
			}
		})
	}
}

func TestDeletion_缺东西(t *testing.T) {
	if _, err := (account.Deletion{}).Run(context.Background(), "u1", account.DeleteHooks{}); err == nil {
		t.Fatal("没有 Eraser 也跑了")
	}
	if _, err := (account.Deletion{Eraser: &eraserLog{}}).Run(context.Background(), "", account.DeleteHooks{}); err == nil {
		t.Fatal("用户编号为空也跑了")
	}
}
