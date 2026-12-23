package localapp

import (
	"context"
	"sync"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// Outbox 内存里的发信替身 (示例与测试用): 记下库要发的每一封信, 不真的发。真实的应用在这里接自己的发信服务
// (SMTP、发信 API), 或把 Message 写进自己的队列就返回 —— 库在请求之外的 goroutine 里调它, 失败只发事件、不重试。
// 记录有上限 (最近的 outboxLimit 封)。
type Outbox struct {
	mu      sync.Mutex
	sent    []Sent
	next    int
	changed chan struct{}
	// unavailable 模拟「发信此刻不能用」(运行中被清空的配置)
	unavailable bool
}

// Sent 一封记下的信与它的序号 (从 0 起, 只增)。
type Sent struct {
	Seq     int
	Message messages.Message
}

const outboxLimit = 1000

var (
	_ localaccount.MessageSender       = (*Outbox)(nil)
	_ localaccount.MessageAvailability = (*Outbox)(nil)
)

// NewOutbox 一个空的发信替身。
func NewOutbox() *Outbox { return &Outbox{changed: make(chan struct{})} }

// SendMessage 记下一封信。信里有码: 真实的发信实现不得把 Code 写进日志。
func (o *Outbox) SendMessage(_ context.Context, m messages.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, Sent{Seq: o.next, Message: m})
	o.next++
	if len(o.sent) > outboxLimit {
		o.sent = o.sent[len(o.sent)-outboxLimit:]
	}
	close(o.changed)
	o.changed = make(chan struct{})
	return nil
}

// MessageAvailable 发信此刻能不能用: 库在对外流程的任何账号查找之前先问它。
func (o *Outbox) MessageAvailable(context.Context) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.unavailable
}

// SetAvailable 模拟发信配置在运行中被清空或恢复。
func (o *Outbox) SetAvailable(on bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.unavailable = !on
}

// Mark 下一封信的序号: 之后用 WaitFor(ctx, mark, …) 只等这之后发出的信。
func (o *Outbox) Mark() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.next
}

// WaitFor 等到序号不小于 since、且 match 认可的一封信 (库在请求之外投递, 请求返回时信可能还没到); ctx 结束时返回它的错误。
func (o *Outbox) WaitFor(ctx context.Context, since int, match func(messages.Message) bool) (messages.Message, error) {
	for {
		o.mu.Lock()
		for _, s := range o.sent {
			if s.Seq >= since && match(s.Message) {
				o.mu.Unlock()
				return s.Message, nil
			}
		}
		changed := o.changed
		o.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return messages.Message{}, ctx.Err()
		}
	}
}

// Since 序号不小于 since 的信 (快照)。
func (o *Outbox) Since(since int) []messages.Message {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []messages.Message
	for _, s := range o.sent {
		if s.Seq >= since {
			out = append(out, s.Message)
		}
	}
	return out
}
