package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// heldInbox 投递卡在 open 关上之前。
type heldInbox struct {
	*inbox
	open chan struct{}
}

func (b heldInbox) SendMessage(ctx context.Context, m messages.Message) error {
	select {
	case <-b.open:
		return b.inbox.SendMessage(ctx, m)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// 重启之前等在途的信发完: 没发完时等着, 期限先到就报错; 发完就返回, 之后再调立刻返回。
func TestWaitDeliveries(t *testing.T) {
	open := make(chan struct{})
	h := newHarness(t, func(c *localaccount.Config) { c.Messages = heldInbox{c.Messages.(*inbox), open} })
	if err := h.a.WaitDeliveries(context.Background()); err != nil {
		t.Fatalf("没有在途的: %v", err)
	}
	h.user("alice", "alice@example.com", strongPassword)
	if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.a.WaitDeliveries(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("还没发完: %v", err)
	}
	time.AfterFunc(20*time.Millisecond, func() { close(open) })
	if err := h.a.WaitDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(h.box.all()); n != 1 {
		t.Fatalf("返回时信还没发出去: %d 封", n)
	}
}
