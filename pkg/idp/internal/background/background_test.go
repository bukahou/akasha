package background

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

type eventLog struct {
	mu     sync.Mutex
	events []audit.Event
}

func (l *eventLog) observe(_ context.Context, e audit.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) snapshot() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.Event(nil), l.events...)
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

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var fast = Backoff{Min: 5 * time.Millisecond, Max: 20 * time.Millisecond}

// panicky 前 panics 次 panic, 之后正常返回 (任务自己做完了)。
func panicky(calls *atomic.Int32, panics int32) func(context.Context) {
	return func(context.Context) {
		if calls.Add(1) <= panics {
			panic("任务里的缺陷")
		}
	}
}

// panic 的任务退避之后重启, 每次一个事件 (Reason = 任务名, 带上游名); 不 panic 的任务做完就返回, 不重跑;
// 全部返回之后 RunAll 返回。
func TestSupervisor_panic之后重启(t *testing.T) {
	flaky, steady := &atomic.Int32{}, &atomic.Int32{}
	ev := &eventLog{}
	done := make(chan struct{})
	go func() {
		Supervisor{Events: ev.observe, Backoff: fast, Logger: slog.New(slog.DiscardHandler)}.RunAll(t.Context(), []Task{
			{Name: "flaky", Provider: "up", Run: panicky(flaky, 2)},
			{Name: "steady", Run: panicky(steady, 0)},
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("任务都做完了, RunAll 应返回")
	}
	if flaky.Load() != 3 || steady.Load() != 1 {
		t.Fatalf("panic 两次的任务应跑 3 次、不 panic 的跑 1 次: %d, %d", flaky.Load(), steady.Load())
	}
	events := ev.snapshot()
	if len(events) != 2 {
		t.Fatalf("两次 panic 应各一个事件: %+v", events)
	}
	for _, e := range events {
		if e.Kind != audit.BackgroundTaskPanicked || e.Reason != "flaky" || e.Provider != "up" || !e.Kind.Degraded() {
			t.Errorf("事件 %+v", e)
		}
	}
}

// 一直 panic 的任务在退避中: ctx 取消时立刻返回, 不等退避走完。
func TestSupervisor_退避中取消即返回(t *testing.T) {
	calls := &atomic.Int32{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Supervisor{Backoff: Backoff{Min: time.Hour, Max: time.Hour}, Logger: slog.New(slog.DiscardHandler)}.
			RunAll(ctx, []Task{{Name: "always", Run: panicky(calls, 1<<30)}})
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("等不到第一次 panic")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("退避中取消, RunAll 应立刻返回")
	}
	if calls.Load() != 1 {
		t.Fatalf("退避一小时之内不该重启: %d 次", calls.Load())
	}
}

// 日志带调用栈 (定位到 panic 的那一行), 只有 panic 值的类型、没有值; 没给 Logger 时写进写日志那一刻的 slog.Default()。
func TestSupervisor_日志带调用栈不带值(t *testing.T) {
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	calls := &atomic.Int32{}
	Supervisor{Backoff: fast}.RunAll(t.Context(), []Task{{Name: "once", Run: panicky(calls, 1)}})
	var entry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == string(audit.BackgroundTaskPanicked) {
			entry = m
		}
	}
	if entry == nil {
		t.Fatalf("slog.Default() 里没有 %s 的日志: %s", audit.BackgroundTaskPanicked, logs.String())
	}
	// 只认函数名: 内联后的闭包在栈里叫什么, 各版本的 Go 不同
	stack, _ := entry["stack"].(string)
	if !strings.Contains(stack, "panicky") || entry["task"] != "once" || entry["panic_type"] != "string" {
		t.Errorf("日志 %v", entry)
	}
	if strings.Contains(logs.String(), "任务里的缺陷") {
		t.Error("日志里不该有 panic 的值")
	}
}

func TestBackoff_不合理的值用默认(t *testing.T) {
	for _, b := range []Backoff{{}, {Min: -1, Max: time.Second}, {Min: time.Second, Max: time.Millisecond}} {
		if lo, hi := b.bounds(); lo != time.Second || hi != time.Minute {
			t.Errorf("%+v: (%s, %s)", b, lo, hi)
		}
	}
	if lo, hi := fast.bounds(); lo != fast.Min || hi != fast.Max {
		t.Errorf("给了的照用: (%s, %s)", lo, hi)
	}
}

// staticProvider 不用发现文档的上游 (测试替身)。
type staticProvider struct{ name string }

func (p staticProvider) Name() string                                      { return p.name }
func (p staticProvider) Begin(http.ResponseWriter, string) (string, error) { return "", nil }
func (p staticProvider) Complete(http.ResponseWriter, *http.Request) (account.UpstreamIdentity, string, error) {
	return account.UpstreamIdentity{}, "", nil
}
func (p staticProvider) Ready() error { return nil }

// 只有用发现文档的上游有任务, 顺序与上游相同, 名字与上游名对得上。
func TestUpstreamDiscoveryTasks(t *testing.T) {
	host := federation.HostSettings{Issuer: "https://app.example.test", CookieSecret: "background-test-secret-not-real",
		SafeNext: func(string) bool { return true }}
	providers, _, err := federation.BuildUpstreams([]federation.OIDCUpstream{
		{Name: "b", IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s"},
		{Name: "a", IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s"},
	}, host)
	if err != nil {
		t.Fatal(err)
	}
	providers = append([]federation.Provider{staticProvider{name: "static"}}, providers...)
	tasks := UpstreamDiscoveryTasks(providers)
	if len(tasks) != 2 || tasks[0].Provider != "b" || tasks[1].Provider != "a" {
		t.Fatalf("任务 %+v", tasks)
	}
	for _, task := range tasks {
		if task.Name != TaskUpstreamDiscovery || task.Run == nil {
			t.Errorf("任务 %+v", task)
		}
	}
	if got := UpstreamDiscoveryTasks(nil); len(got) != 0 {
		t.Errorf("没有上游: %+v", got)
	}
}
