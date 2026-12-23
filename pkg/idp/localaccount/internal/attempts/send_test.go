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
	if d := allow("a@example.com", time.Second); d.Allowed || d.Dimension != DimSendAddress || d.RetryAfter != 59*time.Second {
		t.Fatalf("60 秒冷却期内又发了一次 (或没说还要等 59 秒): %+v", d)
	}
	if d := allow("a@example.com", 61*time.Second); !d.Allowed {
		t.Fatal("冷却过后应当放行")
	}
	if d := allow("a@example.com", 122*time.Second); !d.Allowed {
		t.Fatal("第 3 次应当放行")
	}
	if d := allow("a@example.com", 183*time.Second); d.Allowed || d.RetryAfter != 10*time.Minute-183*time.Second {
		t.Fatalf("10 分钟内第 4 次应当被拒, 并说出窗口还剩多久: %+v", d)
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

func TestAllowSend_地址每天合计与全站(t *testing.T) {
	limits := SendLimits{
		PerAddress:      Window{Limit: 100, Window: time.Hour},
		PerAddressDaily: Window{Limit: 2, Window: 24 * time.Hour},
		PerSource:       Window{Limit: 100, Window: time.Hour},
		Global:          Window{Limit: 3, Window: time.Hour},
	}
	ctx := context.Background()
	store := newFakeStore()
	AllowSend(ctx, store, limits, "register", "a@example.com", "203.0.113.1", base)
	AllowSend(ctx, store, limits, "recover_password", "a@example.com", "203.0.113.2", base)
	if d := AllowSend(ctx, store, limits, "change_email", "a@example.com", "203.0.113.3", base); d.Allowed || d.Dimension != DimSendAddress {
		t.Fatalf("同一地址换着用途、换着来源发, 每天合计应拦住: %+v", d)
	}
	if d := AllowSend(ctx, store, limits, "register", "b@example.com", "203.0.113.4", base); !d.Allowed {
		t.Fatalf("全站第 3 次应放行: %+v", d)
	}
	if d := AllowSend(ctx, store, limits, "register", "c@example.com", "203.0.113.5", base); d.Allowed || d.Dimension != DimSendGlobal {
		t.Fatalf("换着地址、换着来源发, 全站合计应兜住: %+v", d)
	}
	if st, _ := store.PeekCounter(ctx, DimSendGlobal, SendKeyGlobal); st.Count != 3 {
		t.Fatalf("全站计数 %d", st.Count)
	}
}

func TestSendLimits_Validate(t *testing.T) {
	if err := DefaultSendLimits().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (SendLimits{Global: Window{Limit: 1}}).Validate(); err == nil {
		t.Fatal("生效的窗口时长为 0 应当报错")
	}
	if err := (SendLimits{PerSource: Window{Limit: -1, Window: time.Hour}}).Validate(); err == nil {
		t.Fatal("负的次数应当报错")
	}
}

// 单独算每日名额的键, 拿什么地址都撞不上: 地址的 @ 之前可以有冒号。
func TestSendKeyAddressOwnDaily_与别的键不撞(t *testing.T) {
	own := SendKeyAddressOwnDaily("recover", "a@example.com")
	for _, address := range []string{"a@example.com", "recover:a@example.com", "recover_day:a@example.com", ":a@example.com"} {
		for _, key := range []string{SendKeyAddressDaily(address), SendKeyAddress("recover", address), SendKeyAddress("register", address), SendKeySource(address)} {
			if key == own {
				t.Errorf("地址 %q 用得掉别人的名额: %q", address, key)
			}
		}
	}
}
