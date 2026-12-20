package passwordhash

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// fastParams 单测用的小参数 (argon2id 最小内存、bcrypt 最低 cost), 不测耗时的用例用它。
func fastParams() Params {
	return Params{Memory: 64, Time: 1, Threads: 1, LegacyBcryptCost: bcrypt.MinCost, Concurrency: 4, QueueTimeout: time.Second}
}

func newHasher(t testing.TB, p Params) *Hasher {
	t.Helper()
	h, err := NewHasher(p)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func verify(t testing.TB, h *Hasher, stored, plain string) Verdict {
	t.Helper()
	v, err := h.Verify(context.Background(), stored, plain)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestHasher_新哈希是argon2id的PHC串并能校验(t *testing.T) {
	h := newHasher(t, fastParams())
	stored, err := h.Hash(context.Background(), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("新哈希应为 argon2id 的 PHC 串, 得到 %q", stored)
	}
	if v := verify(t, h, stored, "correct horse battery"); !v.OK || v.Rehash {
		t.Fatalf("正确口令应通过且不要求升级, 得到 %+v", v)
	}
	if v := verify(t, h, stored, "wrong horse battery"); v.OK {
		t.Fatal("错误口令通过了")
	}
	other, _ := h.Hash(context.Background(), "correct horse battery")
	if other == stored {
		t.Fatal("两次哈希同一口令得到相同的串: 盐不是随机的")
	}
}

func TestHasher_默认参数(t *testing.T) {
	p := DefaultParams()
	if p.Memory != 19*1024 || p.Time != 2 || p.Threads != 1 || p.LegacyBcryptCost != 10 || p.QueueTimeout != 5*time.Second || p.Concurrency < 1 {
		t.Fatalf("默认参数 %+v 与设计不符 (19 MiB / t=2 / p=1, bcrypt 补齐 10, 排队 5 秒)", p)
	}
}

func TestHasher_存量哈希校验成功即要求升级(t *testing.T) {
	h := newHasher(t, fastParams())
	if v := verify(t, h, mustBcrypt(t, "legacy-password", bcrypt.MinCost), "legacy-password"); !v.OK || !v.Rehash {
		t.Fatalf("bcrypt 存量哈希校验成功应要求升级, 得到 %+v", v)
	}
	if v := verify(t, h, mustBcrypt(t, "legacy-password", bcrypt.MinCost), "wrong"); v.OK || v.Rehash {
		t.Fatalf("口令不对时不得要求升级, 得到 %+v", v)
	}
	old := newHasher(t, Params{Memory: 32, Time: 1, Threads: 1, Concurrency: 1, QueueTimeout: time.Second})
	oldHash, err := old.Hash(context.Background(), "argon-password")
	if err != nil {
		t.Fatal(err)
	}
	if v := verify(t, h, oldHash, "argon-password"); !v.OK || !v.Rehash {
		t.Fatalf("参数与当前不同的 argon2id 哈希校验成功应要求升级, 得到 %+v", v)
	}
}

// 认不出的哈希换成假哈希之后, 即使口令恰好是假哈希的明文 (攻击方猜中明文的最坏情况), 也绝不放行。
// 这里把假哈希换成明文已知的, 测的是结构性拒绝, 不是「随机明文猜不中」的运气。
func TestHasher_认不出的哈希绝不放行(t *testing.T) {
	const known = "attacker-knows-this"
	h := newHasher(t, fastParams())
	dummy, err := newArgon2(h.argon, []byte(known))
	if err != nil {
		t.Fatal(err)
	}
	h.dummyArgon = dummy
	h.dummyBcrypt = mustBcrypt(t, known, bcrypt.MinCost)
	for _, stored := range []string{"", "not-a-hash", "$2a$xx$broken", "!service-account", "$argon2id$v=19$m=999999999,t=1,p=1$AAAA$AAAA"} {
		if v := verify(t, h, stored, known); v.OK || v.Rehash {
			t.Fatalf("stored=%q 且口令等于假哈希的明文时放行了: 代换过的比对结果不能通向放行", stored)
		}
	}
	// 对照: 认得出的哈希 + 正确口令照常放行
	if v := verify(t, h, dummy.format(), known); !v.OK {
		t.Fatal("合法哈希 + 正确口令被拒")
	}
}

func TestHasher_假哈希明文不可预测(t *testing.T) {
	a, b := newHasher(t, fastParams()), newHasher(t, fastParams())
	if a.dummyArgon.format() == b.dummyArgon.format() || a.dummyBcrypt == b.dummyBcrypt {
		t.Fatal("两次构造得到同一个假哈希: 明文不是随机的")
	}
	for _, guess := range []string{"dummy", "", "localauth-dummy"} {
		if a.dummyArgon.matches([]byte(guess)) || compareBcrypt(a.dummyBcrypt, []byte(guess)) {
			t.Fatalf("假哈希的明文可猜: %q", guess)
		}
	}
}

func TestHasher_bcrypt存量只认72字节以内的输入(t *testing.T) {
	h := newHasher(t, fastParams())
	pw := strings.Repeat("a", 72)
	stored := mustBcrypt(t, pw, bcrypt.MinCost)
	if v := verify(t, h, stored, pw); !v.OK {
		t.Fatal("72 字节的原口令应当通过")
	}
	// bcrypt 只看前 72 字节, 所以「原口令 + 任意后缀」在 bcrypt 看来也对; 必须判不对
	if !compareBcrypt(stored, []byte(pw+"tail")) {
		t.Fatal("对照失效: bcrypt 本应把超长输入截到 72 字节后判对")
	}
	if v := verify(t, h, stored, pw+"tail"); v.OK {
		t.Fatal("超过 72 字节的输入通过了: 等于只核对了口令的一部分")
	}
}

func TestHasher_新哈希按规范化后的口令算(t *testing.T) {
	h := newHasher(t, fastParams())
	nfd := "café-password" // é 用 e + 组合重音符
	nfc := "café-password"  // é 用一个码点
	stored, err := h.Hash(context.Background(), nfd)
	if err != nil {
		t.Fatal(err)
	}
	if v := verify(t, h, stored, nfc); !v.OK {
		t.Fatal("同一个口令的两种 Unicode 写法应当得到同样的结果")
	}
	// 旧 bcrypt 哈希按原始字节算: 另一种写法不通过 (当年怎么算的就怎么核对)
	legacy := mustBcrypt(t, nfd, bcrypt.MinCost)
	if v := verify(t, h, legacy, nfd); !v.OK {
		t.Fatal("原始字节应当通过")
	}
	if v := verify(t, h, legacy, nfc); v.OK {
		t.Fatal("旧 bcrypt 哈希不该按规范化后的字节核对")
	}
	if _, err := h.Hash(context.Background(), "bad\x00password"); !errors.Is(err, ErrUnusable) {
		t.Fatalf("含控制字符的口令不能哈希, 得到 %v", err)
	}
}

func TestHasher_并发上限与排队超时(t *testing.T) {
	p := fastParams()
	p.Concurrency, p.QueueTimeout = 1, 20*time.Millisecond
	h := newHasher(t, p)
	release, err := h.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Verify(context.Background(), "", "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("名额占满时排队超时应返回 ErrBusy, 得到 %v", err)
	}
	if _, err := h.Hash(context.Background(), "some-password"); !errors.Is(err, ErrBusy) {
		t.Fatalf("Hash 也受同一个上限, 得到 %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.queueTimeout = time.Hour
	if _, err := h.Verify(ctx, "", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("排队时 ctx 结束应返回它的错误, 得到 %v", err)
	}
	release()
	if _, err := h.Verify(context.Background(), "", "x"); err != nil {
		t.Fatalf("名额释放后应当能校验: %v", err)
	}
}

func TestNewHasher_参数校验(t *testing.T) {
	for name, p := range map[string]Params{
		"内存小于 8×并行度":     {Memory: 7, Time: 1, Threads: 1, Concurrency: 1, QueueTimeout: time.Second},
		"次数为零":           {Memory: 64, Time: 0, Threads: 1, Concurrency: 1, QueueTimeout: time.Second},
		"bcrypt cost 越界": {Memory: 64, Time: 1, Threads: 1, LegacyBcryptCost: 3, Concurrency: 1, QueueTimeout: time.Second},
		"并发上限为零":         {Memory: 64, Time: 1, Threads: 1, Concurrency: 0, QueueTimeout: time.Second},
		"排队时长为零":         {Memory: 64, Time: 1, Threads: 1, Concurrency: 1},
	} {
		if _, err := NewHasher(p); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: 期望 ErrConfig, 得到 %v", name, err)
		}
	}
}

func TestParseArgon2_只认合法的串(t *testing.T) {
	h := newHasher(t, fastParams())
	good, _ := h.Hash(context.Background(), "some-password")
	if _, ok := parseArgon2(good); !ok {
		t.Fatalf("自己生成的串应当认得: %q", good)
	}
	salt, key := "c2FsdHNhbHRzYWx0c2FsdA", "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U"
	for _, bad := range []string{
		"$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,       // 不是 argon2id
		"$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,      // 版本不对
		"$argon2id$v=19$m=4194304,t=1,p=1$" + salt + "$" + key, // 内存超过上限
		"$argon2id$v=19$m=64,t=1,p=1,x=1$" + salt + "$" + key,  // 多余的参数
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "=$" + key,     // 带填充
		"$argon2id$v=19$m=64,t=1,p=1$" + salt,                  // 少一段
		"$argon2id$v=19$m=64,t=1,p=300$" + salt + "$" + key,    // 并行度溢出
	} {
		if _, ok := parseArgon2(bad); ok {
			t.Errorf("不该认得 %q", bad)
		}
	}
}

// absoluteLowerBound 每条路径耗时的绝对下界。下界是绝对值, 不取自被检查路径中的任何一条:
// 基准来自路径之一时, 那条路径退化, 基准也跟着退化, 几条会一起「通过」。
const absoluteLowerBound = 5 * time.Millisecond

func elapsed(t testing.TB, h *Hasher, stored string) time.Duration {
	t.Helper()
	start := time.Now()
	verify(t, h, stored, "guess")
	return time.Since(start)
}

func TestHasher_每条路径都做了工作(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: 跳过耗时测试")
	}
	h := newHasher(t, Params{Memory: 19 * 1024, Time: 2, Threads: 1, LegacyBcryptCost: 10, Concurrency: 1, QueueTimeout: time.Minute})
	argonRow, err := h.Hash(context.Background(), "real-password")
	if err != nil {
		t.Fatal(err)
	}
	for name, stored := range map[string]string{
		"用户不存在 (传空串)":      "",
		"存的值是占位串":          "!service-account",
		"argon2id 行 + 口令错": argonRow,
		"bcrypt 行 + 口令错":   mustBcrypt(t, "real-password", 10),
	} {
		if d := elapsed(t, h, stored); d < absoluteLowerBound {
			t.Errorf("路径 %q 耗时 %v < 绝对下界 %v: 被调用了但没做工作", name, d, absoluteLowerBound)
		}
	}

	// 工作量补齐: argon2id 参数取最小、只靠补齐的那次 bcrypt 撑住时间
	tiny := newHasher(t, Params{Memory: 8, Time: 1, Threads: 1, LegacyBcryptCost: 10, Concurrency: 1, QueueTimeout: time.Minute})
	tinyRow, _ := tiny.Hash(context.Background(), "real-password")
	if d := elapsed(t, tiny, tinyRow); d < absoluteLowerBound {
		t.Errorf("argon2id 行没有补做 bcrypt (%v): 与还停在 bcrypt 的老账号耗时不同", d)
	}
	if d := elapsed(t, tiny, mustBcrypt(t, "real-password", bcrypt.MinCost)); d < absoluteLowerBound {
		t.Errorf("低 cost 的 bcrypt 行没有补齐到目标 cost (%v)", d)
	}
}

// 阳性对照: 去掉补齐 (LegacyBcryptCost = 0) 且 argon2id 参数取最小时, 同样的路径在纳秒到微秒级返回;
// 绝对下界必须抓得住它, 否则上面那条检查是摆设。
func TestHasher_每条路径都做了工作_阳性对照(t *testing.T) {
	mutant := newHasher(t, Params{Memory: 8, Time: 1, Threads: 1, Concurrency: 1, QueueTimeout: time.Minute})
	if d := elapsed(t, mutant, ""); d >= absoluteLowerBound {
		t.Fatalf("没有补齐的小参数变体本应很快返回, 实测 %v: 这条对照失效了", d)
	}
}

// 假哈希与当前参数同源于一次构造: 参数不一致的假哈希做的工作量与真校验不同。
func TestNewHasher_假哈希按当前参数现生成(t *testing.T) {
	p := fastParams()
	p.Memory, p.Time, p.LegacyBcryptCost = 128, 2, 5
	h := newHasher(t, p)
	if h.dummyArgon.params != (argon2Params{memory: 128, time: 2, threads: 1}) || len(h.dummyArgon.key) != keyBytes || len(h.dummyArgon.salt) != saltBytes {
		t.Fatalf("argon2id 假哈希的参数与当前不同: %+v", h.dummyArgon.params)
	}
	if c, ok := bcryptCost(h.dummyBcrypt); !ok || c != 5 {
		t.Fatalf("bcrypt 假哈希的 cost 是 %d (%v), 期望 5", c, ok)
	}
	p.LegacyBcryptCost = 0
	if newHasher(t, p).dummyBcrypt != "" {
		t.Fatal("不补齐 bcrypt 时不该生成 bcrypt 假哈希")
	}
}

// 演示错误不坍缩会怎样泄露: 「口令不对」与「账号没有口令 (空哈希)」得到的底层错误不同,
// 调用方的兜底分支会把后者映射成另一个回答。Verify 只给结论, 这两种在它之外不可区分。
func TestHasher_错误不坍缩的对照(t *testing.T) {
	stored := mustBcrypt(t, "pw", bcrypt.MinCost)
	errMismatch := bcrypt.CompareHashAndPassword([]byte(stored), []byte("wrong"))
	errEmpty := bcrypt.CompareHashAndPassword(nil, []byte("wrong"))
	if errMismatch == nil || errEmpty == nil || errMismatch.Error() == errEmpty.Error() {
		t.Fatalf("两种底层错误本应不同 (%v / %v): 这条对照失效了", errMismatch, errEmpty)
	}
	h := newHasher(t, fastParams())
	if verify(t, h, stored, "wrong") != verify(t, h, "", "wrong") {
		t.Fatal("Verify 对两种情况给出了不同的结论")
	}
}

func TestRecognized(t *testing.T) {
	h := newHasher(t, fastParams())
	argon, err := h.Hash(context.Background(), "a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for stored, want := range map[string]bool{argon: true, string(legacy): true, "": false, "!": false, "$argon2id$v=19$m=1,t=1,p=1$bad$bad": false, "$2b$04$short": false} {
		if got := Recognized(stored); got != want {
			t.Errorf("Recognized(%q) = %v, 期望 %v", stored, got, want)
		}
	}
}
