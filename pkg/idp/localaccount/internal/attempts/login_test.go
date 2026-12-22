package attempts

import (
	"context"
	"testing"
	"time"
)

var testRules = LoginRules{
	Account: Backoff{Threshold: 3, Ceiling: 10, DecayInterval: 5 * time.Minute},
	Source:  Backoff{Threshold: 3, Ceiling: 10, DecayInterval: 5 * time.Minute},
}

// attempt 走一次「Pre → (门面做唯一一次口令校验) → Settle」。
func attempt(store Store, r LoginRules, account, source string, ok bool, now time.Time) LoginResult {
	ctx := context.Background()
	pre := r.Pre(ctx, store, account, source, now)
	return r.Settle(ctx, store, pre, account, source, ok, now)
}

func count(t *testing.T, s Store, dim Dimension, key string) int {
	t.Helper()
	st, err := s.PeekCounter(context.Background(), dim, key)
	if err != nil {
		t.Fatal(err)
	}
	return st.Count
}

func TestLogin_失败两维各计一次且键是原文(t *testing.T) {
	s := newFakeStore()
	if r := attempt(s, testRules, "Alice", "203.0.113.1", false, base); r.Verdict != VerdictDenied {
		t.Fatalf("口令不对应为凭据无效, 得到 %+v", r)
	}
	if count(t, s, DimAccount, "Alice") != 1 || count(t, s, DimSource, "203.0.113.1") != 1 {
		t.Fatal("两维应各计一次")
	}
	if count(t, s, DimAccount, "alice") != 0 {
		t.Fatal("键是提交上来的原文, 不在这里做大小写折叠")
	}
	// 维度互相独立: 登录名恰好是一个地址时, 不与来源维度共用一行
	attempt(s, testRules, "203.0.113.1", "198.51.100.7", false, base)
	if count(t, s, DimSource, "203.0.113.1") != 1 {
		t.Fatal("账号维度的键写进了来源维度")
	}
}

func TestLogin_口令对时不受账号维度约束_默认(t *testing.T) {
	s := newFakeStore()
	for range 3 {
		attempt(s, testRules, "alice", "203.0.113.2", false, base)
	}
	// 换一个来源 (来源维度没到阈值), 账号维度已在退避中
	if r := attempt(s, testRules, "alice", "198.51.100.8", false, base); r.Verdict != VerdictThrottled || r.Dimension != DimAccount {
		t.Fatalf("账号维度退避中、口令不对应为被限 (账号维度), 得到 %+v", r)
	}
	if r := attempt(s, testRules, "alice", "198.51.100.8", true, base); r.Verdict != VerdictAllowed {
		t.Fatalf("默认规则下口令对的人不受账号维度约束, 得到 %+v", r)
	}
	if count(t, s, DimAccount, "alice") != 0 {
		t.Fatal("放行之后账号维度应清零")
	}
}

func TestLogin_退避期间口令对也拒绝_开关打开时(t *testing.T) {
	r := testRules
	r.LockoutBlocksCorrectPassword = true
	s := newFakeStore()
	for range 3 {
		attempt(s, r, "alice", "203.0.113.3", false, base)
	}
	res := attempt(s, r, "alice", "198.51.100.9", true, base)
	if res.Verdict != VerdictThrottled || res.Dimension != DimAccount || res.RetryAfter <= 0 {
		t.Fatalf("开关打开时退避期间口令对也应被限并带等待时长, 得到 %+v", res)
	}
	if count(t, s, DimAccount, "alice") != 3 {
		t.Fatal("被限的这一次不得清零也不得计数")
	}
}

func TestLogin_退避中被拒不再给账号维度计数(t *testing.T) {
	s := newFakeStore()
	for range 3 {
		attempt(s, testRules, "alice", "203.0.113.4", false, base)
	}
	for range 5 {
		attempt(s, testRules, "alice", "", false, base)
	}
	if n := count(t, s, DimAccount, "alice"); n != 3 {
		t.Fatalf("退避中被拒又给账号维度计了数 (%d): 持续施压能把账号永久锁死", n)
	}
}

func TestLogin_来源维度命中时口令对也拒绝且不计数(t *testing.T) {
	s := newFakeStore()
	for i := range 3 {
		attempt(s, testRules, "user"+string(rune('a'+i)), "203.0.113.5", false, base)
	}
	res := attempt(s, testRules, "alice", "203.0.113.5", true, base)
	if res.Verdict != VerdictThrottled || res.Dimension != DimSource || res.RetryAfter <= 0 {
		t.Fatalf("来源维度命中应为被限 (来源维度) 并带等待时长, 得到 %+v", res)
	}
	if count(t, s, DimSource, "203.0.113.5") != 3 || count(t, s, DimAccount, "alice") != 0 {
		t.Fatal("被来源维度拦下的这一次不得计数")
	}
}

func TestLogin_来源是空串时跳过来源维度并标出(t *testing.T) {
	s := newFakeStore()
	res := attempt(s, testRules, "alice", "", false, base)
	if !res.SourceSkipped || res.Verdict != VerdictDenied {
		t.Fatalf("来源不明应降级 (跳过来源维度并标出), 不是拒绝: %+v", res)
	}
	for range 10 {
		attempt(s, testRules, "user", "", false, base)
	}
	if count(t, s, DimSource, "") != 0 {
		t.Fatal("拿空串当来源键计了数: 所有来源不明的请求会在阈值处被一起拒掉")
	}
	// 账号维度照常生效
	if res := attempt(s, testRules, "user", "", false, base); res.Verdict != VerdictThrottled || res.Dimension != DimAccount {
		t.Fatalf("来源不明时账号维度仍应生效, 得到 %+v", res)
	}
}

func TestLogin_关掉来源维度(t *testing.T) {
	r := testRules
	r.SourceOff = true
	s := newFakeStore()
	for range 5 {
		res := attempt(s, r, "u", "203.0.113.6", false, base)
		if res.SourceSkipped {
			t.Fatal("关掉来源维度是有意的配置, 不该每次都标「跳过」")
		}
	}
	if count(t, s, DimSource, "203.0.113.6") != 0 {
		t.Fatal("关掉之后来源维度不该计数")
	}
}

func TestLogin_存储不可用时放行判定并带出错误(t *testing.T) {
	s := newFakeStore()
	s.fail[DimSource] = true
	res := attempt(s, testRules, "alice", "203.0.113.7", true, base)
	if res.Verdict != VerdictAllowed || res.StoreErrs[DimSource] == nil {
		t.Fatalf("来源维度的存储不可用时不阻断登录, 但要带出错误: %+v", res)
	}
	s.fail[DimAccount] = true
	if res := attempt(s, testRules, "alice", "203.0.113.7", false, base); res.StoreErrs[DimAccount] == nil {
		t.Fatalf("账号维度的存储不可用也要带出: %+v", res)
	}
}

func TestBackoff_RetryAfter(t *testing.T) {
	b := Backoff{Threshold: 10, Ceiling: 20, DecayInterval: 5 * time.Minute}
	if d := b.RetryAfter(State{Count: 9, DecayFrom: base}, base); d != 0 {
		t.Errorf("没被拦时应为 0, 得到 %v", d)
	}
	if d := b.RetryAfter(State{Count: 10, DecayFrom: base}, base); d != 5*time.Minute {
		t.Errorf("刚到阈值: 衰减一格即放行, 得到 %v", d)
	}
	if d := b.RetryAfter(State{Count: 10000, DecayFrom: base}, base.Add(time.Minute)); d != 54*time.Minute {
		t.Errorf("封顶后最坏 55 分钟, 已过 1 分钟还剩 54 分钟, 得到 %v", d)
	}
	// 与 Blocked 一致: 过了 RetryAfter 就不再被拦
	st := State{Count: 13, DecayFrom: base}
	d := b.RetryAfter(st, base)
	if !b.Blocked(st, base.Add(d-time.Second)) || b.Blocked(st, base.Add(d)) {
		t.Errorf("RetryAfter (%v) 与 Blocked 的判定对不上", d)
	}
	if got := RoundUpToMinute(61 * time.Second); got != 2*time.Minute {
		t.Errorf("61 秒应取整成 2 分钟, 得到 %v", got)
	}
	if got := RoundUpToMinute(time.Second); got != time.Minute {
		t.Errorf("不足一分钟按一分钟, 得到 %v", got)
	}
}

func TestLogin_来源计数过半(t *testing.T) {
	r := LoginRules{Account: Backoff{Threshold: 3, Ceiling: 20, DecayInterval: time.Minute}, Source: Backoff{Threshold: 10, Ceiling: 20, DecayInterval: time.Minute}}
	s := newFakeStore()
	for i := range 4 {
		attempt(s, r, "u"+string(rune('a'+i)), "203.0.113.8", false, base)
	}
	if half, err := r.SourceCountAtLeastHalf(context.Background(), s, "203.0.113.8", base); err != nil || half {
		t.Fatalf("4/10 还没过半: (%v, %v)", half, err)
	}
	attempt(s, r, "ue", "203.0.113.8", false, base)
	if half, _ := r.SourceCountAtLeastHalf(context.Background(), s, "203.0.113.8", base); !half {
		t.Fatal("5/10 已过半")
	}
	// 按此刻还剩的算, 不按存着的次数: 之后一直没有新的失败, 过一个衰减间隔就不到一半了
	if half, _ := r.SourceCountAtLeastHalf(context.Background(), s, "203.0.113.8", base.Add(time.Minute)); half {
		t.Fatal("衰减之后剩 4/10, 不该算过半")
	}
	if half, _ := r.SourceCountAtLeastHalf(context.Background(), s, "", base); half {
		t.Fatal("来源不明时不算")
	}
}

func TestUnlock(t *testing.T) {
	s := newFakeStore()
	for range 3 {
		attempt(s, testRules, "alice", "203.0.113.9", false, base)
	}
	if err := Unlock(context.Background(), s, "alice"); err != nil {
		t.Fatal(err)
	}
	if count(t, s, DimAccount, "alice") != 0 || count(t, s, DimSource, "203.0.113.9") != 3 {
		t.Fatal("解锁只清账号维度")
	}
}
