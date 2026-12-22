package attempts

import (
	"testing"
	"time"
)

var base = time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)

func TestBackoff(t *testing.T) {
	p := Backoff{Threshold: 10, Ceiling: 20, DecayInterval: 5 * time.Minute}
	cases := []struct {
		name  string
		count int
		since time.Duration // now − DecayFrom
		want  bool
	}{
		{"零计数不拦", 0, 0, false},
		{"未达阈值不拦", 9, 0, false},
		{"刚达阈值就拦", 10, 0, true},
		{"超阈值拦", 15, 0, true},
		{"衰减一格后仍达阈值", 11, 5 * time.Minute, true},
		{"衰减到阈值以下即放行", 10, 5 * time.Minute, false},
		{"衰减足够久后放行", 20, 55 * time.Minute, false},
		// 上界 = (Ceiling − Threshold + 1) × DecayInterval = 55 分钟
		{"封顶后: 一万次计数在 54 分钟时仍拦", 10000, 54 * time.Minute, true},
		{"封顶后: 一万次计数在 56 分钟后放行", 10000, 56 * time.Minute, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := State{Count: c.count, DecayFrom: base.Add(-c.since)}
			if got := p.Blocked(s, base); got != c.want {
				t.Errorf("Blocked(count=%d, since=%v) = %v, 期望 %v", c.count, c.since, got, c.want)
			}
		})
	}
}

// 没有封顶时, 一万次突发在 24 小时后仍然锁着 —— 说明封顶不是装饰。
func TestBackoff_没有封顶会造出超长锁定(t *testing.T) {
	s := State{Count: 10000, DecayFrom: base.Add(-24 * time.Hour)}
	if !(Backoff{Threshold: 10, DecayInterval: 5 * time.Minute}).Blocked(s, base) {
		t.Fatal("无封顶时一万次计数 24 小时后本应仍被拦: 封顶的必要性论证不成立")
	}
	if (Backoff{Threshold: 10, Ceiling: 20, DecayInterval: 5 * time.Minute}).Blocked(s, base) {
		t.Fatal("有封顶时同样的计数 24 小时后应当早已放行")
	}
}

// 不衰减时一年前的失败照样拦人 —— 说明衰减不是可选项。
func TestBackoff_跨周期累积(t *testing.T) {
	s := State{Count: 11, DecayFrom: base.Add(-365 * 24 * time.Hour)}
	if !(Backoff{Threshold: 10}).Blocked(s, base) {
		t.Fatal("不衰减时一年前的 11 次失败本应仍拦: 衰减的必要性论证不成立")
	}
	if DefaultBackoff().Blocked(s, base) {
		t.Fatal("默认策略下一年前的失败应当早已衰减完")
	}
}

func TestBackoff_构造期自检(t *testing.T) {
	for name, p := range map[string]Backoff{
		"阈值为零":   {Threshold: 0, DecayInterval: time.Minute},
		"封顶小于阈值": {Threshold: 10, Ceiling: 5, DecayInterval: time.Minute},
		"封顶等于阈值": {Threshold: 10, Ceiling: 10, DecayInterval: time.Minute},
		"没有封顶":   {Threshold: 10, DecayInterval: time.Minute},
		"未设衰减":   {Threshold: 10},
		"衰减不足一秒": {Threshold: 10, Ceiling: 20, DecayInterval: 999 * time.Millisecond},
		"衰减不是整秒": {Threshold: 10, Ceiling: 20, DecayInterval: 1500 * time.Millisecond},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: 期望构造期报错, 实际通过了", name)
		}
	}
	if err := DefaultBackoff().Validate(); err != nil {
		t.Errorf("默认策略应当合法: %v", err)
	}
}
