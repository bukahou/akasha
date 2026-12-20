package passwordhash

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestBcryptCost(t *testing.T) {
	cases := []struct {
		hash string
		want int
		ok   bool
	}{
		{"$2a$10$abcdefghijklmnopqrstuv", 10, true},
		{"$2a$12$abcdefghijklmnopqrstuv", 12, true},
		{"$2b$04$abcdefghijklmnopqrstuv", 4, true},
		{"$2y$11$abcdefghijklmnopqrstuv", 11, true},
		{"", 0, false},
		{"not-a-hash", 0, false},
		{"$2a$xx$abc", 0, false},
		{"$2a$03$abcdefghijklmnopqrstuv", 0, false}, // 低于 bcrypt 的下限
	}
	for _, c := range cases {
		got, ok := bcryptCost(c.hash)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("bcryptCost(%q) = (%d,%v), 期望 (%d,%v)", c.hash, got, ok, c.want, c.ok)
		}
	}
}

func TestBcryptPadRounds(t *testing.T) {
	cases := []struct {
		name string
		cost int
		want int
	}{
		{"低两档补 3 次 (总工作量 4 倍 = 目标 cost)", 10, 3},
		{"低一档补 1 次", 11, 1},
		{"同档不补", 12, 0},
		{"高于目标不补 (做不了负功, 所以目标 cost 只增不减)", 13, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := bcryptPadRounds(mustBcrypt(t, "x", c.cost), 12); got != c.want {
				t.Errorf("bcryptPadRounds(cost=%d) = %d, 期望 %d", c.cost, got, c.want)
			}
		})
	}
	if got := bcryptPadRounds("", 12); got != 0 {
		t.Errorf("空哈希应当补 0 次, 得到 %d", got)
	}
	if got := bcryptPadRounds(mustBcrypt(t, "x", 4), 0); got != 0 {
		t.Errorf("目标 cost 为 0 (不补齐) 时应补 0 次, 得到 %d", got)
	}
}

func mustBcrypt(t testing.TB, plain string, cost int) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}
