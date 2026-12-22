package memstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

func TestCounters_契约(t *testing.T) {
	localaccounttest.RunCounterStore(t, func(*testing.T) localaccount.CounterStore { return memstore.NewCounters() })
	// 内存里的键逐字节比较: 大小写不同是两个桶
	localaccounttest.AssertKeysDistinct(t, memstore.NewCounters(), "Alice", "alice")
}

func TestCodes_契约(t *testing.T) {
	localaccounttest.RunCodeStore(t, func(*testing.T) localaccount.CodeStore { return memstore.NewCodes() })
}

func TestFlows_契约(t *testing.T) {
	localaccounttest.RunFlowStore(t, func(_ *testing.T, c *localaccounttest.Clock) localaccount.FlowStore {
		return memstore.NewFlows(memstore.WithClock(c.Now))
	})
}

func TestSessions_契约(t *testing.T) {
	localaccounttest.RunSessionStore(t, func(_ *testing.T, c *localaccounttest.Clock) localaccount.SessionStore {
		return memstore.NewSessions(memstore.WithClock(c.Now))
	})
}

func TestEpochs_契约(t *testing.T) {
	localaccounttest.RunEpochStore(t, func(*testing.T) localaccount.EpochStore { return memstore.NewEpochs() })
}

// 内存实现的时间截到整秒 (与真实存储同精度): 亚秒精度的替身会掩盖「同一秒」这类缺陷。
func TestMemstore_时间截到整秒(t *testing.T) {
	ctx := context.Background()
	at := localaccounttest.Base.Add(700 * time.Millisecond)
	st, err := memstore.NewCounters().BumpCounter(ctx, localaccount.CounterLoginAccount, "k", at, localaccount.CounterDecay{})
	if err != nil || st.DecayFrom.Nanosecond() != 0 || st.FirstFailAt.Nanosecond() != 0 {
		t.Fatalf("计数的时刻没截到整秒: %+v (%v)", st, err)
	}
	e := memstore.NewEpochs()
	if err := e.AdvanceEpoch(ctx, "u1", at); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := e.LoadEpoch(ctx, "u1"); got.Nanosecond() != 0 || !got.Equal(at.Truncate(time.Second).Add(time.Second)) {
		t.Fatalf("纪元应向上取整到整秒: %v", got)
	}
	c := memstore.NewCodes()
	if _, err := c.IssueCode(ctx, localaccount.CodeRecord{Purpose: "register", Subject: "a", ExpiresAt: at}, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if rec, _, _, _ := c.FindPendingCode(ctx, "register", "a"); rec.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("码的过期时刻没截到整秒: %v", rec.ExpiresAt)
	}
}
