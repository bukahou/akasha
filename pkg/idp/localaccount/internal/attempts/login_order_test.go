package attempts

import (
	"context"
	"sync"
	"testing"
	"time"
)

// settleConcurrently n 个请求先都做完 Pre (同一时刻到达), 再并发地 Settle (口令都不对)。返回各结论的次数。
func settleConcurrently(t *testing.T, s Store, r LoginRules, n int, account func(i int) string, source string) map[Verdict]int {
	t.Helper()
	ctx := context.Background()
	pres := make([]LoginPre, n)
	for i := range n {
		pres[i] = r.Pre(ctx, s, account(i), source, base)
	}
	out := map[Verdict]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := r.Settle(ctx, s, pres[i], account(i), source, false, base)
			mu.Lock()
			out[res.Verdict]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// 同一时刻到达的一批猜测: 校验之前读到的都是「没到阈值」, 结算时按自增之后的值判 ⇒ 只有前 Threshold 次得到
// 「凭据无效」的评估, 其余被限。
func TestLogin_一批并发的猜测只有阈值内的得到评估(t *testing.T) {
	r := testRules
	r.SourceOff = true
	s := newFakeStore()
	got := settleConcurrently(t, s, r, 30, func(int) string { return "alice" }, "")
	if got[VerdictDenied] != r.Account.Threshold || got[VerdictThrottled] != 30-r.Account.Threshold {
		t.Fatalf("阈值 %d, 30 次并发的猜测得到 %v", r.Account.Threshold, got)
	}
}

// 来源维度同理: 一个来源同时对很多账号各试一次。
func TestLogin_一批并发的喷洒只有来源阈值内的得到评估(t *testing.T) {
	r := testRules
	s := newFakeStore()
	got := settleConcurrently(t, s, r, 20, func(i int) string { return "user" + string(rune('a'+i)) }, "203.0.113.20")
	if got[VerdictDenied] != r.Source.Threshold || got[VerdictThrottled] != 20-r.Source.Threshold {
		t.Fatalf("来源阈值 %d, 20 次并发的喷洒得到 %v", r.Source.Threshold, got)
	}
	counted := 0
	for i := range 20 {
		counted += count(t, s, DimAccount, "user"+string(rune('a'+i)))
	}
	if counted != got[VerdictDenied] {
		t.Fatalf("被来源维度限住的那些不该再给账号维度计数: 账号维度合计 %d, 得到评估的 %d", counted, got[VerdictDenied])
	}
}

// 口令对的那一次: 校验之前读到的计数还没到阈值, 但在它判定之前同一批里的失败已经计上了 ⇒ 被限。
func TestLogin_口令对的判定看判定那一刻的计数(t *testing.T) {
	r := testRules
	r.SourceOff = true
	r.LockoutBlocksCorrectPassword = true
	s := newFakeStore()
	ctx := context.Background()
	correctPre := r.Pre(ctx, s, "alice", "", base)
	settleConcurrently(t, s, r, 5, func(int) string { return "alice" }, "")
	res := r.Settle(ctx, s, correctPre, "alice", "", true, base)
	if res.Verdict != VerdictThrottled || res.Dimension != DimAccount || res.RetryAfter <= 0 {
		t.Fatalf("同一批里排在阈值之后的猜中应被限, 得到 %+v", res)
	}
	if count(t, s, DimAccount, "alice") == 0 {
		t.Fatal("被限的猜中不该清零计数")
	}
}

// 来源维度的口令对同理 (与账号维度的开关无关)。
func TestLogin_口令对的判定看判定那一刻的来源计数(t *testing.T) {
	r := testRules
	s := newFakeStore()
	ctx := context.Background()
	correctPre := r.Pre(ctx, s, "alice", "203.0.113.21", base)
	settleConcurrently(t, s, r, 5, func(i int) string { return "u" + string(rune('a'+i)) }, "203.0.113.21")
	if res := r.Settle(ctx, s, correctPre, "alice", "203.0.113.21", true, base); res.Verdict != VerdictThrottled || res.Dimension != DimSource {
		t.Fatalf("来源维度在判定那一刻已到门槛, 口令对也应被限, 得到 %+v", res)
	}
}

// 成功不清零来源维度: 攻击方用自己的账号插一次成功, 同一来源的计数照样累积到门槛。
func TestLogin_成功不清零来源维度(t *testing.T) {
	r := testRules
	s := newFakeStore()
	attempt(s, r, "victim1", "203.0.113.22", false, base)
	attempt(s, r, "victim2", "203.0.113.22", false, base)
	if res := attempt(s, r, "mallory", "203.0.113.22", true, base); res.Verdict != VerdictAllowed {
		t.Fatalf("自己的账号应放行: %+v", res)
	}
	if n := count(t, s, DimSource, "203.0.113.22"); n != 2 {
		t.Fatalf("成功之后来源维度应原样留着 (2), 得到 %d", n)
	}
	if res := attempt(s, r, "victim3", "203.0.113.22", false, base); res.Verdict != VerdictDenied {
		t.Fatalf("第 3 次喷洒之前只有 2 次, 应得到评估: %+v", res)
	}
	if res := attempt(s, r, "victim4", "203.0.113.22", false, base); res.Verdict != VerdictThrottled || res.Dimension != DimSource {
		t.Fatalf("第 4 次喷洒应被来源维度限住 (成功没有把计数清零), 得到 %+v", res)
	}
}

// 两维的门槛各自独立。
func TestLogin_来源维度有自己的门槛(t *testing.T) {
	r := LoginRules{
		Account: Backoff{Threshold: 2, Ceiling: 5, DecayInterval: time.Minute},
		Source:  Backoff{Threshold: 4, Ceiling: 7, DecayInterval: time.Minute},
	}
	s := newFakeStore()
	for i := range 3 {
		if res := attempt(s, r, "user"+string(rune('a'+i)), "203.0.113.23", false, base); res.Verdict != VerdictDenied {
			t.Fatalf("第 %d 次 (来源门槛 4) 不该被限: %+v", i+1, res)
		}
	}
	if res := attempt(s, r, "userd", "203.0.113.23", false, base); res.Verdict != VerdictDenied {
		t.Fatalf("第 4 次之前只有 3 次, 不该被限: %+v", res)
	}
	if res := attempt(s, r, "usere", "203.0.113.23", false, base); res.Verdict != VerdictThrottled || res.Dimension != DimSource {
		t.Fatalf("第 5 次之前已有 4 次, 应被来源维度限住: %+v", res)
	}
	if res := attempt(s, r, "alice", "198.51.100.23", false, base); res.Verdict != VerdictDenied {
		t.Fatal(res)
	}
	attempt(s, r, "alice", "198.51.100.24", false, base)
	if res := attempt(s, r, "alice", "198.51.100.25", false, base); res.Verdict != VerdictThrottled || res.Dimension != DimAccount {
		t.Fatalf("账号维度门槛 2: 第 3 次应被限, 得到 %+v", res)
	}
}

// 自增时已经减过该衰减的: 「这一次之前」就是自增之后的次数减一, 读与自增之间别人计上的、清零过的都在里面。
func TestBackoff_自增之后判这一次之前(t *testing.T) {
	b := Backoff{Threshold: 3, Ceiling: 10, DecayInterval: 5 * time.Minute}
	bump := func(s State, times int) State {
		for range times {
			s = b.Decay().Bump(s, base)
		}
		return s
	}
	pre := State{Count: 2, FirstFailAt: base, DecayFrom: base.Add(-11 * time.Minute)} // 衰减两格: 还剩 0
	if b.reachedBeforeThis(bump(pre, 1)) {
		t.Error("衰减到 0 之后的第一次不该算到了阈值")
	}
	if !b.reachedBeforeThis(bump(pre, 4)) {
		t.Error("读与自增之间别人计了 3 次 (都在此刻), 应算到了阈值")
	}
	if !b.reachedBeforeThis(bump(State{Count: 2, DecayFrom: base}, 2)) {
		t.Error("没衰减的 2 次 + 别人 1 次 = 3, 应算到了阈值")
	}
	// 读与自增之间被清零过: 只看清零之后的
	if b.reachedBeforeThis(bump(State{}, 1)) {
		t.Error("清零之后的第一次不该算到了阈值")
	}
	if !b.reachedBeforeThis(bump(State{}, 4)) {
		t.Error("清零之后已有 3 次, 应算到了阈值")
	}
	// 到了封顶: 次数不再涨, 并发的每一次都读到封顶那个数, 仍算到了阈值
	if full := bump(State{}, 50); full.Count != 10 || !b.reachedBeforeThis(full) || !b.reachedBeforeThis(bump(full, 1)) {
		t.Errorf("到了封顶 %+v, 应算到了阈值", full)
	}
}
