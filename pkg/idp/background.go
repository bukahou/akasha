package idp

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
)

// 后台任务的名字 (事件的 Reason; 字符串值稳定)。
const (
	taskJanitor           = "janitor"
	taskPublicKeys        = "public_keys"
	taskUpstreamDiscovery = "upstream_discovery"
)

// backgroundTask Run 里的一个后台任务。
type backgroundTask struct {
	name string
	// provider 上游名 (上游发现的任务)
	provider string
	run      func(context.Context)
}

// restartBackoff 任务 panic 之后的重启退避: 从 min 起翻倍, 封顶 max; 一次跑了超过 max 才 panic 的, 退避从头算
// (偶发的 panic 不累积等待)。零值 = 1 秒起、封顶 1 分钟。
type restartBackoff struct{ min, max time.Duration }

func (b restartBackoff) bounds() (time.Duration, time.Duration) {
	if b.min <= 0 || b.max < b.min {
		return time.Second, time.Minute
	}
	return b.min, b.max
}

// supervise 跑一个后台任务到它正常返回 (ctx 取消, 或任务自己做完了 —— 上游的发现文档取到即停)。panic 时拦下、
// 记日志与事件 (audit.BackgroundTaskPanicked), 退避之后重启; 退避也受 ctx 取消。
func (e *Engine) supervise(ctx context.Context, t backgroundTask) {
	minDelay, maxDelay := e.taskRestart.bounds()
	delay := minDelay
	for {
		started := time.Now()
		if !e.runGuarded(ctx, t) {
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
func (e *Engine) runGuarded(ctx context.Context, t backgroundTask) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			e.log().ErrorContext(ctx, "后台任务 panic, 退避之后重启", "event", string(audit.BackgroundTaskPanicked),
				"task", t.name, "provider", t.provider, "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			audit.Notify(ctx, e.log(), e.events, audit.Event{Kind: audit.BackgroundTaskPanicked, Reason: t.name, Provider: t.provider})
		}
	}()
	t.run(ctx)
	return false
}
