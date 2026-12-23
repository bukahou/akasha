package memstore_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

var base = localaccounttest.Base

// evictions 收到的 store.evicted 事件。
type evictions struct {
	mu   sync.Mutex
	list []audit.Event
}

func (e *evictions) observe(_ context.Context, ev audit.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, ev)
}

func (e *evictions) total() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ev := range e.list {
		if ev.Kind != audit.StoreEvicted {
			panic("不是淘汰事件: " + string(ev.Kind))
		}
		n += ev.Count
	}
	return n
}

func fixedClock(t time.Time) memstore.Option {
	return memstore.WithClock(func() time.Time { return t })
}

func bump(t *testing.T, s *memstore.Counters, dim localaccount.CounterDimension, key string, times int, at time.Time) {
	t.Helper()
	for range times {
		if _, err := s.BumpCounter(context.Background(), dim, key, at, localaccount.CounterDecay{}); err != nil {
			t.Fatal(err)
		}
	}
}

func count(s *memstore.Counters, dim localaccount.CounterDimension, key string) int {
	st, _ := s.PeekCounter(context.Background(), dim, key)
	return st.Count
}

const acct = localaccount.CounterLoginAccount

// 攻击方灌进大量新登录名, 别人的锁不能因此被挤掉 (否则「灌键」就是绕过锁定的办法)。
func TestCounters_灌满之后锁着的条目不被挤掉(t *testing.T) {
	ev := &evictions{}
	s := memstore.NewCounters(memstore.WithMaxEntries(50), memstore.WithEvents(ev.observe), fixedClock(base.Add(time.Minute)))
	bump(t, s, acct, "victim", 10, base) // 到了默认门槛 10: 锁着
	for i := range 500 {
		bump(t, s, acct, fmt.Sprintf("flood-%d", i), 1, base.Add(time.Minute))
	}
	if got := count(s, acct, "victim"); got != 10 {
		t.Fatalf("锁着的计数被挤掉了 (现在 %d): 灌新键就能解锁别人的账号", got)
	}
	if n := ev.total(); n != 451 {
		t.Errorf("淘汰了 %d 条, 期望 451 (上限 50、灌了 500 条, 锁着的那条留着)", n)
	}
	// 别的维有自己的上限: 灌满登录名这一维挤不到来源维
	bump(t, s, localaccount.CounterLoginSource, "203.0.113.9", 1, base)
	if count(s, localaccount.CounterLoginSource, "203.0.113.9") != 1 {
		t.Error("来源维的计数没记上")
	}
}

func TestCounters_淘汰顺序(t *testing.T) {
	now := base
	t.Run("先清已衰减完的", func(t *testing.T) {
		s := memstore.NewCounters(memstore.WithMaxEntries(3), fixedClock(now))
		bump(t, s, acct, "spent", 1, now.Add(-6*time.Minute)) // 衰减间隔 5 分钟: 1 次已衰减完
		bump(t, s, acct, "older", 5, now.Add(-9*time.Minute)) // 失败得更早, 但 5 次还没衰减完
		bump(t, s, acct, "locked", 10, now.Add(-3*time.Minute))
		bump(t, s, acct, "new", 1, now)
		if count(s, acct, "spent") != 0 || count(s, acct, "older") != 5 || count(s, acct, "locked") != 10 {
			t.Errorf("应先清掉衰减完的 (哪怕别的失败得更早): spent=%d older=%d locked=%d", count(s, acct, "spent"), count(s, acct, "older"), count(s, acct, "locked"))
		}
	})
	t.Run("再挤最早失败且没被锁的", func(t *testing.T) {
		s := memstore.NewCounters(memstore.WithMaxEntries(3), fixedClock(now))
		bump(t, s, acct, "locked", 10, now.Add(-4*time.Minute)) // 比 old 还早, 但锁着
		bump(t, s, acct, "old", 1, now.Add(-2*time.Minute))
		bump(t, s, acct, "newer", 1, now.Add(-time.Minute))
		bump(t, s, acct, "new", 1, now)
		if count(s, acct, "old") != 0 || count(s, acct, "newer") != 1 || count(s, acct, "locked") != 10 {
			t.Errorf("应挤掉没被锁的里最早失败的 old: old=%d newer=%d locked=%d", count(s, acct, "old"), count(s, acct, "newer"), count(s, acct, "locked"))
		}
	})
	t.Run("都锁着时挤最早解锁的", func(t *testing.T) {
		s := memstore.NewCounters(memstore.WithMaxEntries(2), fixedClock(now))
		bump(t, s, acct, "soon", 10, now.Add(-4*time.Minute))  // 计数 10: 再过 1 分钟解锁
		bump(t, s, acct, "later", 15, now.Add(-5*time.Minute)) // 计数 15: 还要 25 分钟 (失败得更早, 但解锁得更晚)
		bump(t, s, acct, "new", 1, now)
		if count(s, acct, "soon") != 0 || count(s, acct, "later") != 15 {
			t.Errorf("应挤掉最早解锁的 soon: soon=%d later=%d", count(s, acct, "soon"), count(s, acct, "later"))
		}
	})
	t.Run("来源维按来源的门槛判锁", func(t *testing.T) {
		src := localaccount.CounterLoginSource
		s := memstore.NewCounters(memstore.WithMaxEntries(2), fixedClock(now))
		bump(t, s, src, "busy", 30, now.Add(-2*time.Minute)) // 30 次: 账号维的门槛会判锁, 来源维 (默认 50) 不算
		bump(t, s, src, "locked", 50, now.Add(-3*time.Minute))
		bump(t, s, src, "new", 1, now)
		if count(s, src, "busy") != 0 || count(s, src, "locked") != 50 {
			t.Errorf("来源维应按自己的门槛判: busy=%d locked=%d", count(s, src, "busy"), count(s, src, "locked"))
		}
	})
	t.Run("固定窗口的维挤最早的", func(t *testing.T) {
		dim := localaccount.CounterSendAddress
		s := memstore.NewCounters(memstore.WithMaxEntries(2), fixedClock(now))
		bump(t, s, dim, "send:register:a@example.com", 3, now.Add(-2*time.Minute))
		bump(t, s, dim, "send:register:b@example.com", 1, now.Add(-time.Minute))
		bump(t, s, dim, "send:register:c@example.com", 1, now)
		if count(s, dim, "send:register:a@example.com") != 0 || count(s, dim, "send:register:b@example.com") != 1 {
			t.Error("应挤掉最早的那条")
		}
	})
	t.Run("门面的规则更严时按它判", func(t *testing.T) {
		rules := localaccount.DefaultThrottleRules()
		rules.Threshold, rules.Ceiling = 3, 5
		s := memstore.NewCounters(memstore.WithMaxEntries(2), memstore.WithThrottleRules(rules), fixedClock(now))
		bump(t, s, acct, "locked", 3, now.Add(-2*time.Minute)) // 门槛 3: 锁着 (默认规则下不算)
		bump(t, s, acct, "free", 1, now.Add(-time.Minute))
		bump(t, s, acct, "new", 1, now)
		if count(s, acct, "locked") != 3 || count(s, acct, "free") != 0 {
			t.Error("没按传入的规则判锁")
		}
	})
}

func TestCodes_满了先清过期与用过的再挤最早过期的(t *testing.T) {
	ctx := context.Background()
	ev := &evictions{}
	s := memstore.NewCodes(memstore.WithMaxEntries(2), memstore.WithEvents(ev.observe), fixedClock(base))
	issue := func(subject string, expires time.Time) string {
		t.Helper()
		id, err := s.IssueCode(ctx, localaccount.CodeRecord{Purpose: "register", Subject: subject, ExpiresAt: expires}, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	pending := func(subject string) bool {
		_, _, found, _ := s.FindPendingCode(ctx, "register", subject)
		return found
	}
	issue("expired", base.Add(-time.Second))
	issue("keep", base.Add(10*time.Minute))
	issue("late", base.Add(20*time.Minute))
	if pending("expired") || !pending("keep") || !pending("late") {
		t.Fatal("应先清掉已过期的那条")
	}
	issue("next", base.Add(30*time.Minute))
	if pending("keep") || !pending("late") || !pending("next") {
		t.Error("都没过期时应挤掉最早过期的")
	}
	if ev.total() != 2 || ev.list[0].Reason != "codes" {
		t.Errorf("淘汰事件 %+v", ev.list)
	}
}

func TestFlows_满了先清过期的再挤最早过期的(t *testing.T) {
	ctx := context.Background()
	clock := localaccounttest.NewClock()
	s := memstore.NewFlows(memstore.WithMaxEntries(2), memstore.WithClock(clock.Now))
	put := func(k string, ttl time.Duration) {
		t.Helper()
		if err := s.PutFlow(ctx, k, []byte(k), ttl); err != nil {
			t.Fatal(err)
		}
	}
	has := func(k string) bool { // 取出之后放回去 (只看在不在)
		v, found, _ := s.TakeFlow(ctx, k)
		if found {
			_ = s.PutFlow(ctx, k, v, time.Hour)
		}
		return found
	}
	put("short", time.Minute)
	put("long", time.Hour)
	clock.Advance(2 * time.Minute)
	put("new", time.Hour)
	if has("short") {
		t.Fatal("过期的应先被清掉")
	}
	s2 := memstore.NewFlows(memstore.WithMaxEntries(2), memstore.WithClock(clock.Now))
	for _, kv := range []struct {
		k   string
		ttl time.Duration
	}{{"a", 10 * time.Minute}, {"b", 20 * time.Minute}, {"c", 30 * time.Minute}} {
		if err := s2.PutFlow(ctx, kv.k, nil, kv.ttl); err != nil {
			t.Fatal(err)
		}
	}
	if _, found, _ := s2.TakeFlow(ctx, "a"); found {
		t.Error("应挤掉最早过期的 a")
	}
	if _, found, _ := s2.TakeFlow(ctx, "b"); !found {
		t.Error("b 不该被挤掉")
	}
}

func TestSessions_满了先挤吊销的(t *testing.T) {
	ctx := context.Background()
	clock := localaccounttest.NewClock()
	s := memstore.NewSessions(memstore.WithMaxEntries(2), memstore.WithClock(clock.Now))
	create := func(tok string, exp time.Duration) localaccount.SessionRecord {
		t.Helper()
		rec, err := s.CreateSession(ctx, localaccount.SessionRecord{UserID: "u1", CreatedAt: base, ExpiresAt: base.Add(exp)}, localaccount.RefreshHashes{Token: []byte(tok)})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	create("valid", time.Hour)
	create("revoked", 2*time.Hour)
	if err := s.RevokeSessionByHash(ctx, []byte("revoked")); err != nil {
		t.Fatal(err)
	}
	create("new", 3*time.Hour)
	if _, out, _ := s.RotateSession(ctx, localaccount.RefreshHashes{Token: []byte("revoked")}, localaccount.RefreshHashes{Token: []byte("x")}, base.Add(time.Hour), base, localaccount.Device{}); out != localaccount.RotateUnknown {
		t.Errorf("吊销的那条应先被挤掉, 轮换得到 %v", out)
	}
	if _, ok, _ := s.FindSessionByHash(ctx, []byte("valid")); !ok {
		t.Error("有效的会话不该在吊销的之前被挤掉")
	}
}

func TestEpochs_满了挤最早的纪元_全站纪元不挤(t *testing.T) {
	ctx := context.Background()
	ev := &evictions{}
	s := memstore.NewEpochs(memstore.WithMaxEntries(3), memstore.WithEvents(ev.observe))
	for key, at := range map[string]time.Time{"": base.Add(-48 * time.Hour), "old": base.Add(-time.Hour), "new": base} {
		if err := s.AdvanceEpoch(ctx, key, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AdvanceEpoch(ctx, "newest", base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.LoadEpoch(ctx, "old"); found {
		t.Error("应挤掉最早的用户纪元")
	}
	if _, found, _ := s.LoadEpoch(ctx, ""); !found {
		t.Error("全站纪元被挤掉了: 「登出所有人」失效")
	}
	if ev.total() != 1 || ev.list[0].Reason != "epochs" {
		t.Errorf("淘汰事件 %+v", ev.list)
	}
}

func TestWithMaxEntries_小于1是编程错误(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("WithMaxEntries(0) 没有 panic: 等于不设上限")
		}
	}()
	memstore.WithMaxEntries(0)
}

func TestCounters_淘汰事件带维度不带键(t *testing.T) {
	ev := &evictions{}
	s := memstore.NewCounters(memstore.WithMaxEntries(1), memstore.WithEvents(ev.observe), fixedClock(base))
	bump(t, s, acct, "first-secret-name", 1, base)
	bump(t, s, acct, "second", 1, base)
	if len(ev.list) != 1 {
		t.Fatalf("事件 %+v", ev.list)
	}
	e := ev.list[0]
	if e.Count != 1 || e.Reason != "counters" || e.Dimension != string(acct) || e.Detail != "" || e.Attempted != "" {
		t.Errorf("事件 %+v: 带条数、存储与维度, 不带键", e)
	}
}
