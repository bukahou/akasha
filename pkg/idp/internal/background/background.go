// Package background 后台任务的看守: 每个任务一个 goroutine, panic 时拦下、记日志与事件、退避之后重启。
// 身份内核的 Engine 与第三方登录入口的 Run 都用它。
package background

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// TaskUpstreamDiscovery 上游发现的任务名 (事件的 Reason; 字符串值稳定)。
const TaskUpstreamDiscovery = "upstream_discovery"

// Task 一个后台任务。
type Task struct {
	// Name 任务名 (事件的 Reason; 字符串值稳定)
	Name string
	// Provider 上游名 (上游发现的任务; 别的任务为空)
	Provider string
	// Run 跑到 ctx 取消, 或自己做完 (上游的发现文档取到即停)
	Run func(context.Context)
}

// Backoff 任务 panic 之后的重启退避: 从 Min 起翻倍, 封顶 Max; 一次跑了超过 Max 才 panic 的, 退避从头算
// (偶发的 panic 不累积等待)。零值 (或不合理的值) = 1 秒起、封顶 1 分钟。
type Backoff struct{ Min, Max time.Duration }

func (b Backoff) bounds() (time.Duration, time.Duration) {
	if b.Min <= 0 || b.Max < b.Min {
		return time.Second, time.Minute
	}
	return b.Min, b.Max
}

// Supervisor 看守一组后台任务。
type Supervisor struct {
	// Logger nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
	// Events 任务被拦下的 panic 的事件 (audit.BackgroundTaskPanicked); nil = 不通知
	Events audit.Observer
	// Backoff 重启的退避; 零值 = 默认
	Backoff Backoff
}

// RunAll 每个任务一个 goroutine 跑到它正常返回, 阻塞到全部返回 (ctx 取消之后, 退避中的任务也立即返回)。
func (s Supervisor) RunAll(ctx context.Context, tasks []Task) {
	var wg sync.WaitGroup
	for _, t := range tasks {
		wg.Go(func() { s.supervise(ctx, t) })
	}
	wg.Wait()
}

// supervise 跑一个任务到它正常返回 (ctx 取消, 或任务自己做完了)。panic 时拦下、记日志与事件, 退避之后重启;
// 退避也受 ctx 取消。
func (s Supervisor) supervise(ctx context.Context, t Task) {
	minDelay, maxDelay := s.Backoff.bounds()
	delay := minDelay
	for {
		started := time.Now()
		if !s.runGuarded(ctx, t) {
			return
		}
		if time.Since(started) > maxDelay {
			delay = minDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(delay*2, maxDelay)
	}
}

// runGuarded 跑一次; panic 了返回 true。日志与事件里只有任务名与 panic 值的类型 (值本身可能带着宿主的数据);
// 日志另带调用栈 (函数名、文件行号与参数的原始字, 不含字符串的内容), 事件不带。
//
// 拦下之后宿主实现里的状态不可知: panic 时它若持有锁又没在 defer 里释放, 重启的任务与走同一把锁的请求会一起卡住。
// 事件算降级 (audit.Kind.Degraded), 按降级告警的宿主看得见。
func (s Supervisor) runGuarded(ctx context.Context, t Task) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			s.log().ErrorContext(ctx, "后台任务 panic, 退避之后重启", "event", string(audit.BackgroundTaskPanicked),
				"task", t.Name, "provider", t.Provider, "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			audit.Notify(ctx, s.log(), s.Events, audit.Event{Kind: audit.BackgroundTaskPanicked, Reason: t.Name, Provider: t.Provider})
		}
	}()
	t.Run(ctx)
	return false
}

func (s Supervisor) log() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

// discoverer 后台取发现文档的上游 (federation.OIDCProvider)。
type discoverer interface {
	RunDiscovery(ctx context.Context)
}

// UpstreamDiscoveryTasks 各上游「还没取到发现文档就接着取」的任务 (有退避, 取到即停), 顺序与 providers 相同;
// 不用发现文档的上游不在里面。
func UpstreamDiscoveryTasks(providers []federation.Provider) []Task {
	var tasks []Task
	for _, p := range providers {
		if d, ok := p.(discoverer); ok {
			tasks = append(tasks, Task{Name: TaskUpstreamDiscovery, Provider: p.Name(), Run: d.RunDiscovery})
		}
	}
	return tasks
}
