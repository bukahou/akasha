package localaccount_test

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// argon2Row 按给定参数算一行 argon2id 的 PHC 串 (应用调高参数之前算的存量行)。
func argon2Row(plain string, memory, time uint32) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(plain), salt, time, memory, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=1$%s$%s", memory, time, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// 登录名不存在与「存在但存的哈希是旧参数」做同样多的哈希工作 (应用调高参数之后, 还没再登录过的账号不能按耗时标出来)。
// 确定性的断言: 数工作量, 不计时。
func TestSignIn_存量哈希与假哈希的工作量相同(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Password.Argon2Memory, c.Policy.Password.Argon2Time = 256, 3
		c.Policy.Password.LegacyBcryptCost = bcrypt.MinCost + 1
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
		c.Policy.Login.Threshold, c.Policy.Login.Ceiling = 1000, 1001
	})
	h.dir.add("dormant", "", false, argon2Row(strongPassword, 64, 1))
	legacy, _ := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	h.dir.add("legacy", "", false, string(legacy))
	h.user("current", "", strongPassword)
	work := func(name string) (uint64, uint64) {
		a0, b0 := localaccount.HashWorkForTest(h.a)
		_, _ = h.signIn(name, "not-the-password")
		a1, b1 := localaccount.HashWorkForTest(h.a)
		return a1 - a0, b1 - b0
	}
	wantA, wantB := work("nobody")
	for _, name := range []string{"dormant", "legacy", "current"} {
		a, b := work(name)
		if a < wantA || a > wantA+3 || b != wantB {
			t.Errorf("%s: 工作量 argon2id %d、bcrypt %d, 与登录名不存在 (%d、%d) 不同: 耗时标出了账号存在", name, a, b, wantA, wantB)
		}
	}
	if h.ev.has(audit.PasswordLegacyCostAboveTarget) {
		t.Fatal("这些行都补得齐, 不该发 legacy_cost_above_target")
	}
	heavy, _ := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost+2)
	h.dir.add("heavy", "", false, string(heavy))
	_, _ = h.signIn("heavy", "not-the-password")
	if !h.ev.has(audit.PasswordLegacyCostAboveTarget) {
		t.Fatal("存的 bcrypt cost 高于补齐的目标: 应发 password.legacy_cost_above_target")
	}
	h.dir.add("oversized", "", false, argon2Row(strongPassword, 256*5, 1))
	if _, err := h.signIn("oversized", strongPassword); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials || !h.ev.has(audit.PasswordStoredParamsRejected) {
		t.Fatalf("参数超过当前 4 倍的行按认不出处理并留痕: %v", err)
	}
}
