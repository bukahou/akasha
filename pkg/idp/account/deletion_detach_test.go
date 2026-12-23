package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// ctxLog 记下每一步拿到的 ctx 是不是已经取消、有没有总时限; cancelAt 那一步做完时取消请求 (用户关掉页面)。
type ctxLog struct {
	cancel   context.CancelFunc
	cancelAt account.DeletionStep
	calls    []string
	deadline map[string]time.Time
}

func (l *ctxLog) step(name account.DeletionStep) func(context.Context, account.UserID) error {
	return func(ctx context.Context, _ account.UserID) error {
		l.calls = append(l.calls, string(name))
		if d, ok := ctx.Deadline(); ok {
			l.deadline[string(name)] = d
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == l.cancelAt {
			l.cancel()
		}
		return nil
	}
}

func (l *ctxLog) MarkDeleting(ctx context.Context, id account.UserID) error {
	return l.step(account.DeletionDisable)(ctx, id)
}

func (l *ctxLog) DeleteUser(ctx context.Context, id account.UserID) error {
	return l.step(account.DeletionDeleteUser)(ctx, id)
}

// 从停用起不随请求取消 (停用之后停下来, 账号就登录不了、数据也没删), 并共用一个总时限。
func TestDeletion_停用之后不随请求中断(t *testing.T) {
	steps := account.AllDeletionSteps()
	for _, cancelAt := range steps[1:] {
		t.Run(string(cancelAt), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l := &ctxLog{cancel: cancel, cancelAt: cancelAt, deadline: map[string]time.Time{}}
			d := account.Deletion{Eraser: l, LocalData: l.step(account.DeletionLocalData), Grants: l.step(account.DeletionGrants),
				Upstream: l.step(account.DeletionUpstream), Progress: func(ctx context.Context, s account.DeletionStep) {
					if s != account.DeletionBefore && ctx.Err() != nil {
						t.Errorf("%s 做完的通知拿到已取消的 ctx", s)
					}
				}}
			start := time.Now()
			_, err := d.Run(ctx, "u1", account.DeleteHooks{Before: l.step(account.DeletionBefore), After: l.step(account.DeletionAfter)})
			if err != nil || !slices.Equal(l.calls, stepNames(steps)) {
				t.Fatalf("在 %s 之后关掉页面: 走到 %v (%v), 期望走完", cancelAt, l.calls, err)
			}
			if _, ok := l.deadline["before"]; ok {
				t.Error("Before 应当随请求走, 不套总时限")
			}
			want := l.deadline["disable"]
			if left := want.Sub(start); left <= 0 || left > account.DeletionTimeout+time.Minute || left < account.DeletionTimeout-time.Minute {
				t.Errorf("总时限 %v, 期望约 %v", left, account.DeletionTimeout)
			}
			for _, s := range stepNames(steps[1:]) {
				if !l.deadline[s].Equal(want) {
					t.Errorf("%s 的时限 %v 与停用的 %v 不同: 要共用一个总时限", s, l.deadline[s], want)
				}
			}
		})
	}
}

// 停用之前请求就取消了 (包括在 Before 里): 什么都不动。
func TestDeletion_停用之前随请求取消(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &ctxLog{cancel: cancel, cancelAt: account.DeletionBefore, deadline: map[string]time.Time{}}
	d := account.Deletion{Eraser: l}
	report, err := d.Run(ctx, "u1", account.DeleteHooks{Before: l.step(account.DeletionBefore)})
	if !errors.Is(err, context.Canceled) || !slices.Equal(l.calls, []string{"before"}) {
		t.Fatalf("走到 %v (%v), 期望停在停用之前", l.calls, err)
	}
	var de *account.DeletionError
	if !errors.As(err, &de) || de.Step != account.DeletionDisable || len(report.Completed) != 1 {
		t.Errorf("报告 %v, 错误 %v, 期望停在 disable 这一步", report.Completed, err)
	}
}
