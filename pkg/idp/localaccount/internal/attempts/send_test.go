package attempts

import (
	"context"
	"testing"
	"time"
)

func TestAllowSend_地址维度与冷却(t *testing.T) {
	store := newFakeStore()
	limits := SendLimits{
		PerAddress: Window{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second},
		PerSource:  Window{Limit: 100, Window: time.Hour},
	}
	ctx := context.Background()
	allow := func(addr string, at time.Duration) SendDecision {
		return AllowSend(ctx, store, limits, "register", addr, "203.0.113.1", base.Add(at))
	}
	if d := allow("a@example.com", 0); !d.Allowed {
		t.Fatal("第一次应当放行")
	}
	if d := allow("a@example.com", time.Second); d.Allowed || d.Dimension != DimSendAddress {
		t.Fatalf("60 秒冷却期内又发了一次: %+v", d)
	}
	if d := allow("a@example.com", 61*time.Second); !d.Allowed {
		t.Fatal("冷却过后应当放行")
	}
	if d := allow("a@example.com", 122*time.Second); !d.Allowed {
		t.Fatal("第 3 次应当放行")
	}
	if d := allow("a@example.com", 183*time.Second); d.Allowed {
		t.Fatal("10 分钟内第 4 次应当被拒")
	}
	if d := allow("b@example.com", 183*time.Second); !d.Allowed {
		t.Fatal("别的地址不该受影响")
	}
	if d := allow("a@example.com", 11*time.Minute); !d.Allowed {
		t.Fatal("窗口过期后应当重新计数")
	}
}

func TestAllowSend_来源维度(t *testing.T) {
	store := newFakeStore()
	limits := SendLimits{PerAddress: Window{Limit: 100, Window: time.Hour}, PerSource: Window{Limit: 2, Window: time.Hour}}
	ctx := context.Background()
	AllowSend(ctx, store, limits, "register", "a@example.com", "203.0.113.9", base)
	AllowSend(ctx, store, limits, "register", "b@example.com", "203.0.113.9", base)
	if d := AllowSend(ctx, store, limits, "register", "c@example.com", "203.0.113.9", base); d.Allowed || d.Dimension != DimSendSource {
		t.Fatalf("同一来源对很多地址狂发没被拦: %+v", d)
	}
	// 来源是空串: 只做地址维度并标出, 不拿空串当一个键
	d := AllowSend(ctx, store, limits, "register", "d@example.com", "", base)
	if !d.Allowed || !d.SourceSkipped {
		t.Fatalf("来源不明时应只做地址维度并标出: %+v", d)
	}
	if st, _ := store.PeekCounter(ctx, DimSendSource, SendKeySource("")); st.Count != 0 {
		t.Fatal("空串被当成了一个来源键计数")
	}
}

func TestAllowSend_存储不可用时放行并标出(t *testing.T) {
	store := newFakeStore()
	store.fail[DimSendAddress] = true
	d := AllowSend(context.Background(), store, DefaultSendLimits(), "register", "a@example.com", "203.0.113.1", base)
	if !d.Allowed || d.StoreErrs[DimSendAddress] == nil {
		t.Fatalf("计数存储不可用时应放行并带出错误 (fail-open 要留痕): %+v", d)
	}
}

func TestSendKeys_持久格式(t *testing.T) {
	if got := SendKeyAddress("register", "a@example.com"); got != "send:register:a@example.com" {
		t.Errorf("地址维度的键 %q", got)
	}
	if got := SendKeySource("203.0.113.1"); got != "send:ip:203.0.113.1" {
		t.Errorf("来源维度的键 %q", got)
	}
}
