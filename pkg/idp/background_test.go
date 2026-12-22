package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/internal/background"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// panickyRecords 清理过期凭证时前 panics 次 panic 的协议状态存储 (宿主实现里的缺陷)。
type panickyRecords struct {
	store.Records
	calls  *atomic.Int32
	panics int32
}

func (p panickyRecords) PurgeExpired(ctx context.Context, before op.PurgeCutoffs) (int64, int64, error) {
	if n := p.calls.Add(1); n <= p.panics {
		panic("宿主实现里的缺陷")
	}
	return p.Records.PurgeExpired(ctx, before)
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
	e.taskRestart = background.Backoff{Min: 10 * time.Millisecond, Max: 40 * time.Millisecond}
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
	e.taskRestart = background.Backoff{Min: time.Hour, Max: time.Hour}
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

// lockedBuffer 并发写日志用的缓冲。
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Split(strings.TrimSpace(b.buf.String()), "\n")
}

// 拦下的 panic: 日志带调用栈 (能定位到宿主实现里的那一行), 只有 panic 值的类型、没有值; 事件算降级、不带调用栈。
func TestRun_后台任务panic的日志带调用栈(t *testing.T) {
	calls := &atomic.Int32{}
	ev := &eventLog{}
	logs := &lockedBuffer{}
	cfg := minimalConfig(t)
	cfg.Records = panickyRecords{Records: store.NewMemory(), calls: calls, panics: 1}
	cfg.Events = ev.observe
	cfg.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.taskRestart = background.Backoff{Min: 10 * time.Millisecond, Max: 40 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	waitFor(t, "panic 之后重启", func() bool { return calls.Load() >= 2 })
	cancel()
	<-done
	var entry map[string]any
	for _, line := range logs.lines() {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == string(audit.BackgroundTaskPanicked) {
			entry = m
		}
	}
	if entry == nil {
		t.Fatalf("没有 %s 的日志: %v", audit.BackgroundTaskPanicked, logs.lines())
	}
	stack, _ := entry["stack"].(string)
	if !strings.Contains(stack, "panickyRecords.PurgeExpired") {
		t.Fatalf("日志的调用栈里没有 panic 的位置: %q", stack)
	}
	if entry["panic_type"] != "string" || strings.Contains(stack, "宿主实现里的缺陷") {
		t.Fatalf("日志只该有 panic 值的类型, 不该有值: %v", entry)
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	for _, e := range ev.events {
		if e.Kind == audit.BackgroundTaskPanicked && (!e.Kind.Degraded() || strings.Contains(e.Detail, "goroutine")) {
			t.Fatalf("事件应算降级、不带调用栈: %+v", e)
		}
	}
}
