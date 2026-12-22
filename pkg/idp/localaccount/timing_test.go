package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 耗时: 口令登录的四种失败 —— 登录名不存在、口令不对、存的值认不出、账号被锁 (口令对) —— 耗时没有统计上的差别。
// 每种都做满一次口令校验的工作; 少做的那一条 (不存在时不跑假哈希、被锁时跳过哈希) 会快上两个数量级, 这里一定红。
//
// 用比默认小、但远大于查表开销的哈希参数 (4 MiB、t = 2); 四种交错采样, 比中位数。-short 下跳过。
func TestSignIn_四种失败的耗时没有差别(t *testing.T) {
	if testing.Short() {
		t.Skip("耗时测试在 -short 下跳过")
	}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Password = localaccount.PasswordPolicy{Argon2Memory: 4 * 1024, Argon2Time: 2, LegacyBcryptCost: 6}
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
	})
	ctx := context.Background()
	const samples = 25
	hash, err := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
	if err != nil {
		t.Fatal(err)
	}
	for i := range samples {
		h.dir.add(fmt.Sprintf("wrong-%d", i), "", false, hash)
		h.dir.add(fmt.Sprintf("odd-%d", i), "", false, "!placeholder")
	}
	h.dir.add("locked", "", false, hash)
	for range 10 {
		if _, err := h.counters.BumpCounter(ctx, localaccount.CounterLoginAccount, "locked", h.clk.now(), localaccount.CounterDecay{}); err != nil {
			t.Fatal(err)
		}
	}
	paths := []struct {
		name string
		try  func(i int) error
		want localaccount.Code
	}{
		{"登录名不存在", func(i int) error { _, err := h.signIn(fmt.Sprintf("ghost-%d", i), strongPassword); return err }, localaccount.CodeInvalidCredentials},
		{"口令不对", func(i int) error { _, err := h.signIn(fmt.Sprintf("wrong-%d", i), "wrong password!"); return err }, localaccount.CodeInvalidCredentials},
		{"存的值认不出", func(i int) error { _, err := h.signIn(fmt.Sprintf("odd-%d", i), strongPassword); return err }, localaccount.CodeInvalidCredentials},
		{"被锁 (口令对)", func(int) error { _, err := h.signIn("locked", strongPassword); return err }, localaccount.CodeThrottled},
	}
	durations := make([][]time.Duration, len(paths))
	for i := range samples {
		for p, path := range paths {
			start := time.Now()
			err := path.try(i)
			durations[p] = append(durations[p], time.Since(start))
			if !errors.Is(err, path.want) {
				t.Fatalf("%s 第 %d 次: 期望 %s, 得到 %v", path.name, i, path.want, err)
			}
		}
	}
	medians := make([]time.Duration, len(paths))
	for p := range paths {
		slices.Sort(durations[p])
		medians[p] = durations[p][samples/2]
	}
	slowest := slices.Max(medians)
	for p, m := range medians {
		if ratio := float64(m) / float64(slowest); ratio < 0.6 {
			t.Errorf("%s 的中位耗时 %v 只有最慢一种 (%v) 的 %.0f%%: 这条路少做了口令校验的工作", paths[p].name, m, slowest, ratio*100)
		}
	}
	t.Logf("中位耗时: %v", medians)
}
