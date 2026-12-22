package refreshreuse

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestCheckGrace(t *testing.T) {
	for d, ok := range map[time.Duration]bool{
		0: true, time.Second: true, 10 * time.Second: true, MaxGrace: true,
		-time.Second: false, time.Millisecond: false, time.Second - 1: false, MaxGrace + 1: false, time.Hour: false,
	} {
		if err := CheckGrace(d); (err == nil) != ok || (err != nil && !errors.Is(err, ErrGrace)) {
			t.Errorf("%v: %v, 期望合法 = %v", d, err, ok)
		}
	}
}

func TestWithin(t *testing.T) {
	at := time.Unix(1700000000, 0)
	for name, c := range map[string]struct {
		replaced, now time.Time
		grace         time.Duration
		want          bool
	}{
		"刚换掉":            {at, at, 10 * time.Second, true},
		"宽限期的最后一刻之前":     {at, at.Add(10*time.Second - 1), 10 * time.Second, true},
		"刚好到期":           {at, at.Add(10 * time.Second), 10 * time.Second, false},
		"没开":             {at, at, 0, false},
		"不知道什么时候换掉的":     {time.Time{}, at, 10 * time.Second, false},
		"换掉的时刻比这边的钟晚一点":  {at.Add(5 * time.Second), at, 10 * time.Second, true},
		"换掉的时刻比这边的钟晚得离谱": {at.Add(5*time.Second + 1), at, 10 * time.Second, false},
	} {
		if got := Within(c.replaced, c.now, c.grace); got != c.want {
			t.Errorf("%s: %v, 期望 %v", name, got, c.want)
		}
	}
}

// 固定向量: 算法一变, 发版那一刻正在宽限期内的重试就对不上, 会被当成重放。
func TestDerive(t *testing.T) {
	key := bytes.Repeat([]byte{7}, MinKeyBytes)
	const want = "a9e2df23cfc31befcb0c4376fb668cd9a527c9dbcf5499ffff6de9e08e7a1513"
	if got := hex.EncodeToString(Derive(key, "purpose", "token")); got != want {
		t.Errorf("Derive = %s, 期望 %s", got, want)
	}
	base := Derive(key, "purpose", "token")
	for name, other := range map[string][]byte{
		"换密钥": Derive(bytes.Repeat([]byte{8}, MinKeyBytes), "purpose", "token"), "换用途": Derive(key, "purpose2", "token"),
		"换令牌": Derive(key, "purpose", "token2"), "两段的分界挪一位": Derive(key, "purposet", "oken"),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("%s之后结果没变", name)
		}
	}
}
