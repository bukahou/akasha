package mcpaccess

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/internal/sealed"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// 允许凭证 5 分钟后过期, 停车的请求还没过期也不认; 签发时刻在将来的 (钟差超过一分钟) 也不认。
func TestTicket_有效期(t *testing.T) {
	records := store.NewMCPMemory()
	m := &MCPAccess{ticketKey: sealed.DeriveKey("secret", ticketKeyInfo), records: records}
	const handle = "00000000000000000000000000000000000000000000000000000000000000aa"
	if err := records.ParkRequest(context.Background(), &store.ParkedRequest{HandleHash: op.HashOpaque(handle), Request: "/authorize?x", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for age, ok := range map[time.Duration]bool{0: true, ticketTTL - 5*time.Second: true, ticketTTL + time.Second: false, -2 * time.Minute: false} {
		sealedTicket := sealed.Seal(m.ticketKey, "u", ticket{Handle: handle, Scope: "read", At: time.Now().Add(-age).Unix()})
		if _, _, err := m.openTicket(context.Background(), sealedTicket, "u"); (err == nil) != ok || (!ok && !errors.Is(err, ErrInvalidHandle)) {
			t.Errorf("%v 之前签的: %v, 期望有效 %v", age, err, ok)
		}
	}
}
