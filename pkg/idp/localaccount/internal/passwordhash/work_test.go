package passwordhash

import (
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// workOf 一次校验做了多少工作量 (argon2id 的 KiB × 遍数, bcrypt 的轮数)。
func workOf(t *testing.T, h *Hasher, stored, plain string) (uint64, uint64, Verdict) {
	t.Helper()
	a0, b0 := h.Work()
	v := verify(t, h, stored, plain)
	a1, b1 := h.Work()
	return a1 - a0, b1 - b0, v
}

func hashWith(t *testing.T, p Params, plain string) string {
	t.Helper()
	p.Concurrency, p.QueueTimeout = 1, time.Second
	s, err := newHasher(t, p).Hash(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// 工作量补齐: 登录名不存在 (假哈希)、当前参数的行、参数旧了的 argon2id 行、cost 低的 bcrypt 行, 每次校验的工作量相同
// (确定性的断言, 不靠计时)。
func TestHasher_存量行补齐到同样的工作量(t *testing.T) {
	cur := Params{Memory: 256, Time: 3, Threads: 1, LegacyBcryptCost: 6, Concurrency: 2, QueueTimeout: time.Second}
	h := newHasher(t, cur)
	wantArgon, wantBcrypt, _ := workOf(t, h, "", "guess")
	if wantArgon != 256*3 || wantBcrypt != 1<<6 {
		t.Fatalf("假哈希的工作量: argon2id %d (应 %d), bcrypt %d (应 %d)", wantArgon, 256*3, wantBcrypt, 1<<6)
	}
	rows := map[string]string{
		"当前参数的行":           hashWith(t, cur, "pw"),
		"内存与遍数都旧了的行":       hashWith(t, Params{Memory: 64, Time: 1, Threads: 1}, "pw"),
		"遍数旧了的行":           hashWith(t, Params{Memory: 256, Time: 2, Threads: 1}, "pw"),
		"内存旧了、差额除不尽的行":     hashWith(t, Params{Memory: 100, Time: 1, Threads: 1}, "pw"),
		"cost 低的 bcrypt 行": mustBcrypt(t, "pw", bcrypt.MinCost),
	}
	for name, stored := range rows {
		for _, plain := range []string{"pw", "wrong"} {
			a, b, v := workOf(t, h, stored, plain)
			if b != wantBcrypt || a < wantArgon || a > wantArgon+uint64(cur.Time) {
				t.Errorf("%s (口令 %q): 工作量 argon2id %d、bcrypt %d, 与登录名不存在 (%d、%d) 不同", name, plain, a, b, wantArgon, wantBcrypt)
			}
			if v.OK != (plain == "pw") || v.AboveTarget {
				t.Errorf("%s (口令 %q): %+v", name, plain, v)
			}
		}
	}
}

// 比目标还重的存量行补不了: 标出来 (调用方留痕), 照常校验。
func TestHasher_比目标重的存量行标出来(t *testing.T) {
	h := newHasher(t, Params{Memory: 64, Time: 1, Threads: 1, LegacyBcryptCost: bcrypt.MinCost, Concurrency: 2, QueueTimeout: time.Second})
	for name, stored := range map[string]string{
		"argon2id 参数比当前重":  hashWith(t, Params{Memory: 128, Time: 2, Threads: 1}, "pw"),
		"bcrypt cost 比目标高": mustBcrypt(t, "pw", bcrypt.MinCost+1),
	} {
		if v := verify(t, h, stored, "pw"); !v.OK || !v.AboveTarget {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

// 存量 argon2id 参数超过当前的 4 倍: 按认不出的哈希处理 (口令对也不放行), 只做当前参数的工作量。
func TestHasher_存量参数超过上限按认不出处理(t *testing.T) {
	cur := Params{Memory: 64, Time: 1, Threads: 1, Concurrency: 2, QueueTimeout: time.Second}
	h := newHasher(t, cur)
	for name, p := range map[string]Params{
		"内存超过 4 倍": {Memory: 64*maxStoredFactor + 8, Time: 1, Threads: 1},
		"遍数超过 4 倍": {Memory: 64, Time: maxStoredFactor + 1, Threads: 1},
	} {
		a, _, v := workOf(t, h, hashWith(t, p, "pw"), "pw")
		if v.OK || !v.Rejected || a != 64 {
			t.Errorf("%s: %+v, argon2id 工作量 %d (应只做当前参数的 64)", name, v, a)
		}
	}
	if v := verify(t, h, hashWith(t, Params{Memory: 64 * maxStoredFactor, Time: maxStoredFactor, Threads: 1}, "pw"), "pw"); !v.OK || v.Rejected {
		t.Errorf("正好 4 倍以内的应照常校验: %+v", v)
	}
}
