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

// 允许凭证 5 分钟后不再新鲜 (点允许要重新问); 签发时刻在将来的 (钟差超过一分钟) 不认。
func TestTicket_有效期(t *testing.T) {
	records := store.NewMCPMemory()
	m := &MCPAccess{ticketKey: sealed.DeriveKey("secret", ticketKeyInfo), records: records}
	const handle = "00000000000000000000000000000000000000000000000000000000000000aa"
	if err := records.ParkRequest(context.Background(), &store.ParkedRequest{HandleHash: op.HashOpaque(handle), Request: "/authorize?x", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for age, want := range map[time.Duration]struct{ valid, fresh bool }{
		0: {true, true}, ticketTTL - 5*time.Second: {true, true}, ticketTTL + time.Second: {true, false}, -2 * time.Minute: {false, true},
	} {
		sealedTicket := sealed.Seal(m.ticketKey, "u", ticket{Handle: handle, Scope: "read", At: time.Now().Add(-age).Unix()})
		got, _, err := m.openTicket(context.Background(), sealedTicket, "u")
		if (err == nil) != want.valid || (!want.valid && !errors.Is(err, ErrInvalidHandle)) || got.fresh() != want.fresh {
			t.Errorf("%v 之前签的: %v, 新鲜 %v, 期望 %+v", age, err, got.fresh(), want)
		}
	}
}
