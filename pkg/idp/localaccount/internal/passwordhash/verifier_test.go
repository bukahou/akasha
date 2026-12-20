package passwordhash

import (
	"testing"
	"time"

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
			h, err := bcrypt.GenerateFromPassword([]byte("x"), c.cost)
			if err != nil {
				t.Fatal(err)
			}
			if got := bcryptPadRounds(string(h), 12); got != c.want {
				t.Errorf("bcryptPadRounds(cost=%d) = %d, 期望 %d", c.cost, got, c.want)
			}
		})
	}
	// 非法哈希不补: 它由绝对下界测试负责抓
	if got := bcryptPadRounds("", 12); got != 0 {
		t.Errorf("空哈希应当补 0 次, 得到 %d", got)
	}
}

// 认不出的哈希被换成假哈希之后, 即使口令恰好是假哈希的明文 (攻击者猜中明文的最坏情况), 也绝不放行。
// 这里直接构造一个明文已知的假哈希, 测的是结构性拒绝, 不是「随机明文猜不中」的运气。
func TestVerifier_代换过就绝不放行(t *testing.T) {
	const known = "attacker-knows-this"
	h, err := bcrypt.GenerateFromPassword([]byte(known), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{cost: bcrypt.MinCost, dummyHash: string(h)}

	for _, stored := range []string{"", "not-a-bcrypt-hash", "$2a$xx$broken"} {
		if v.Verify(stored, known) {
			t.Fatalf("stored=%q 且口令等于假哈希的明文时放行了: 代换过的比对结果不能通向放行", stored)
		}
	}
	// 对照: 合法哈希 + 正确口令照常放行, 否则这条拒绝把正常登录也拦了
	if !v.Verify(string(h), known) {
		t.Fatal("合法哈希 + 正确口令被拒")
	}
}

func TestVerifier_假哈希明文不可预测(t *testing.T) {
	v1, err := NewVerifier(bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := NewVerifier(bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if v1.dummyHash == v2.dummyHash {
		t.Fatal("两次构造得到同一个假哈希: 明文不是随机的")
	}
	for _, guess := range []string{"localauth-dummy", "dummy", ""} {
		if bcrypt.CompareHashAndPassword([]byte(v1.dummyHash), []byte(guess)) == nil {
			t.Fatalf("假哈希的明文可猜: %q", guess)
		}
	}
}

func TestNewVerifier_假哈希按目标cost现生成(t *testing.T) {
	for _, c := range []int{bcrypt.MinCost, 6} {
		v, err := NewVerifier(c)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := bcryptCost(v.dummyHash)
		if !ok || got != c {
			t.Errorf("cost=%d 时假哈希的 cost = %d (ok=%v): 两者必须同源于一次构造", c, got, ok)
		}
	}
	if _, err := NewVerifier(bcrypt.MaxCost + 1); err == nil {
		t.Error("超出范围的 cost 应当拒绝构造")
	}
}

// absoluteLowerBound 每条凭据路径耗时的绝对下界。下界是绝对值, 不取自被检查路径中的任何一条:
// 基准来自路径之一时, 那条路径退化, 基准也跟着退化, 几条会一起「通过」。
// 5ms 与缺陷态 (几十纳秒) 之间隔着五个数量级, 没有要调参的灰区。
const absoluteLowerBound = 5 * time.Millisecond

func TestVerifier_每条路径都做了工作(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: 跳过耗时测试")
	}
	v, err := NewVerifier(10) // 真实 cost, 单次约几十毫秒
	if err != nil {
		t.Fatal(err)
	}
	realHash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	paths := map[string]string{
		"用户不存在 (传空串)":   "",
		"存在 + 口令错":      string(realHash),
		"存的值是占位串":       "!service-account",
		"低一档的老哈希 (被补齐)": mustBcrypt(t, "pw", 9),
	}
	for name, stored := range paths {
		start := time.Now()
		v.Verify(stored, "guess")
		if d := time.Since(start); d < absoluteLowerBound {
			t.Errorf("路径 %q 耗时 %v < 绝对下界 %v: 被调用了但没做工作", name, d, absoluteLowerBound)
		}
	}
}

// 阳性对照: 假哈希是空串的变体仍满足「唯一调用点且支配所有返回」, 比对却在纳秒级返回;
// 绝对下界必须抓得住它, 否则上面那条检查是摆设。
func TestVerifier_每条路径都做了工作_阳性对照(t *testing.T) {
	mutant := &Verifier{cost: 10, dummyHash: ""}
	start := time.Now()
	mutant.Verify("", "guess")
	if d := time.Since(start); d >= absoluteLowerBound {
		t.Fatalf("非法假哈希的变体本应在纳秒级返回, 实测 %v: 这条对照失效了", d)
	}
}

// 演示错误不坍缩会怎样泄露: 「口令不对」与「账号没有口令 (空哈希)」得到的底层错误不同,
// 调用方的兜底分支会把后者映射成另一个回答。Verify 返回 bool, 所以这两种在它之外不可区分。
func TestVerifier_错误不坍缩的对照(t *testing.T) {
	realHash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	errMismatch := bcrypt.CompareHashAndPassword(realHash, []byte("wrong"))
	errEmpty := bcrypt.CompareHashAndPassword(nil, []byte("wrong"))
	if errMismatch == nil || errEmpty == nil || errMismatch.Error() == errEmpty.Error() {
		t.Fatalf("两种底层错误本应不同 (%v / %v): 这条对照失效了", errMismatch, errEmpty)
	}
	v := &Verifier{cost: bcrypt.MinCost, dummyHash: string(realHash)}
	if v.Verify(string(realHash), "wrong") != v.Verify("", "wrong") {
		t.Fatal("Verify 对两种情况给出了不同的结果")
	}
}

func mustBcrypt(t *testing.T, plain string, cost int) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}
