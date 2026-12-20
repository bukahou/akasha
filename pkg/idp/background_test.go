package idp

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// panickyRecords 清理过期凭证时前 panics 次 panic 的协议状态存储 (宿主实现里的缺陷)。
type panickyRecords struct {
	store.Records
	calls  *atomic.Int32
	panics int32
}

func (p panickyRecords) PurgeExpired(ctx context.Context, codesBefore, refreshesBefore time.Time) (int64, int64, error) {
	if n := p.calls.Add(1); n <= p.panics {
		panic("宿主实现里的缺陷")
	}
	return p.Records.PurgeExpired(ctx, codesBefore, refreshesBefore)
}

type eventLog struct {
	mu     sync.Mutex
	events []audit.Event
}

func (l *eventLog) observe(_ context.Context, e audit.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) count(k audit.Kind, reason string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.events {
		if e.Kind == k && e.Reason == reason {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等不到: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 后台任务 panic (清理时宿主的 Records panic): 进程不崩, 任务被拦下、记事件、退避之后重启; ctx 取消后 Run 返回。
func TestRun_后台任务panic之后重启(t *testing.T) {
	calls := &atomic.Int32{}
	ev := &eventLog{}
	cfg := minimalConfig(t)
	cfg.Records = panickyRecords{Records: store.NewMemory(), calls: calls, panics: 2}
	cfg.Events = ev.observe
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.taskRestart = restartBackoff{min: 10 * time.Millisecond, max: 40 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	waitFor(t, "第三次清理 (panic 两次之后重启成功)", func() bool { return calls.Load() >= 3 })
	if n := ev.count(audit.BackgroundTaskPanicked, taskJanitor); n != 2 {
		t.Fatalf("两次 panic 应各留一个事件, 得到 %d", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消之后 Run 没有返回")
	}
}

// 一直 panic 的任务在退避中: ctx 取消时立刻结束, 不等退避走完。
func TestRun_退避中取消即返回(t *testing.T) {
	calls := &atomic.Int32{}
	cfg := minimalConfig(t)
	cfg.Records = panickyRecords{Records: store.NewMemory(), calls: calls, panics: 1 << 30}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.taskRestart = restartBackoff{min: time.Hour, max: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	waitFor(t, "第一次 panic", func() bool { return calls.Load() >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("退避中取消, Run 应立刻返回")
	}
	if calls.Load() != 1 {
		t.Fatalf("退避一小时之内不该重启: %d 次", calls.Load())
	}
}
