package verification

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

var testPepper = []byte("test-pepper-at-least-16-bytes")

func newCodes(t *testing.T, store Store, max int, now func() time.Time) *Codes {
	t.Helper()
	if now == nil {
		now = time.Now
	}
	c, err := NewCodes(Options{Store: store, Current: testPepper, TTL: 10 * time.Minute, MaxAttempts: max, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func reasonOf(err error) Reason {
	var ie *InvalidError
	if errors.As(err, &ie) {
		return ie.Reason
	}
	return 0
}

func TestVerify_全流程与一次性消费(t *testing.T) {
	c := newCodes(t, newFakeStore(), 5, nil)
	ctx := context.Background()
	code, err := c.Issue(ctx, "register", "a@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 6 {
		t.Fatalf("码应为 6 位, 得到 %q", code)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", wrong); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("错码应为 ErrInvalidCode, 得到 %v", err)
	}
	proof, err := c.Verify(ctx, "register", "a@example.com", code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Consume(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Consume(ctx, proof); !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("同一个凭据被消费了两次 (%v)", err)
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", code); reasonOf(err) != ReasonNotFound {
		t.Fatalf("消费后的码不得再通过, 且应是「根本没有」, 得到 %v", err)
	}
}

func TestVerify_用途隔离(t *testing.T) {
	c := newCodes(t, newFakeStore(), 5, nil)
	ctx := context.Background()
	code, _ := c.Issue(ctx, "recover_password", "u1", "a@example.com")
	if _, err := c.Verify(ctx, "change_email", "u1", code); err == nil {
		t.Fatal("找回口令的码被当成改邮箱的码通过了")
	}
}

func TestVerify_尝试上限(t *testing.T) {
	c := newCodes(t, newFakeStore(), 3, nil)
	ctx := context.Background()
	code, _ := c.Issue(ctx, "register", "a@example.com", "")
	var reasons []Reason
	for range 3 {
		_, err := c.Verify(ctx, "register", "a@example.com", "x")
		reasons = append(reasons, reasonOf(err))
	}
	if reasons[2] != ReasonExhausted {
		t.Errorf("第 3 次错码把这一行试到上限, 原因应为 Exhausted, 得到 %v", reasons)
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", code); reasonOf(err) != ReasonExhausted {
		t.Fatalf("试到上限后正确的码仍然通过或原因不对 (%v): 在线猜码没有代价", err)
	}
}

func TestVerify_根本没有不计次(t *testing.T) {
	store := newFakeStore()
	c := newCodes(t, store, 5, nil)
	for range 10 {
		_, err := c.Verify(context.Background(), "register", "nobody@example.com", "123456")
		if reasonOf(err) != ReasonNotFound {
			t.Fatalf("不存在的主体原因应为 NotFound, 得到 %v", err)
		}
	}
	for _, r := range store.rows {
		if r.rec.Subject == "nobody@example.com" {
			t.Fatal("对不存在的主体不该写它名下的东西")
		}
	}
	if store.seq != 1 {
		t.Fatalf("占位的行只写一次, 之后只计次, 得到 %d 行", store.seq)
	}
}

func TestVerify_重发即覆盖(t *testing.T) {
	c := newCodes(t, newFakeStore(), 5, nil)
	ctx := context.Background()
	first, _ := c.Issue(ctx, "register", "a@example.com", "")
	second, _ := c.Issue(ctx, "register", "a@example.com", "")
	if first != second {
		if _, err := c.Verify(ctx, "register", "a@example.com", first); err == nil {
			t.Fatal("重发后旧码仍然有效")
		}
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", second); err != nil {
		t.Fatalf("新码应有效: %v", err)
	}
}

func TestVerify_过期(t *testing.T) {
	now := time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)
	clock := now
	c := newCodes(t, newFakeStore(), 5, func() time.Time { return clock })
	ctx := context.Background()
	code, _ := c.Issue(ctx, "register", "a@example.com", "")
	clock = now.Add(10 * time.Minute)
	if _, err := c.Verify(ctx, "register", "a@example.com", code); reasonOf(err) != ReasonExpired {
		t.Fatalf("到期那一刻起码失效, 得到 %v", err)
	}
}

// 按行的计次存不进去时不比对: 先占名额、后比对, 占不到名额就是存储错误 (不计次地比对等于不限次)。
func TestVerify_计次存不进去时不比对(t *testing.T) {
	store := newFakeStore()
	c := newCodes(t, store, 5, nil)
	ctx := context.Background()
	code, err := c.Issue(ctx, "register", "a@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	store.failBump = true
	if _, err := c.Verify(ctx, "register", "a@example.com", "x"); !errors.Is(err, ErrStore) {
		t.Fatalf("计次失败应是存储错误, 得到 %v", err)
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", code); !errors.Is(err, ErrStore) {
		t.Fatalf("计次失败时正确的码也不比对, 得到 %v", err)
	}
}

func TestHash_密钥不同则哈希不同(t *testing.T) {
	a := Hash([]byte("pepper-number-one-16b"), "register", "s", "123456")
	b := Hash([]byte("pepper-number-two-16b"), "register", "s", "123456")
	if bytes.Equal(a, b) {
		t.Fatal("不同密钥得到同一个哈希")
	}
}

func TestNewCodes_参数校验(t *testing.T) {
	ok := Options{Store: newFakeStore(), Current: testPepper, TTL: time.Minute, MaxAttempts: 5, Now: time.Now}
	bad := map[string]func(o *Options){
		"短密钥 (库泄露时 10^6 种的码靠它撑着)": func(o *Options) { o.Current = []byte("short") },
		"旧密钥太短":     func(o *Options) { o.Previous = [][]byte{[]byte("short")} },
		"没有存储":      func(o *Options) { o.Store = nil },
		"尝试上限为零":    func(o *Options) { o.MaxAttempts = 0 },
		"累计计数器没给上限": func(o *Options) { o.Failures = newFakeFailures() },
		"未知格式":      func(o *Options) { o.Format = 9 },
	}
	for name, mutate := range bad {
		o := ok
		mutate(&o)
		if _, err := NewCodes(o); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: 期望 ErrConfig, 得到 %v", name, err)
		}
	}
	if _, err := NewCodes(ok); err != nil {
		t.Fatal(err)
	}
}

// 持久格式: HMAC-SHA256(密钥, 用途 \0 主体 \0 码)。已有存储里在途的码按它核对, 改了就全部作废。
func TestHash_持久格式(t *testing.T) {
	got := hex.EncodeToString(Hash(testPepper, "register", "a@example.com", "123456"))
	if got != "300a69bbd7726ecf0f5e61231ccf9a3f076439fec77d297da27f5f1f6018a887" {
		t.Fatalf("HMAC 输入的格式变了: %s", got)
	}
}

func TestVerify_轮换期间旧密钥签的码照常可用(t *testing.T) {
	store := newFakeStore()
	oldKey, newKey := []byte("old-key-at-least-16-bytes"), []byte("new-key-at-least-16-bytes")
	mk := func(cur []byte, prev ...[]byte) *Codes {
		c, err := NewCodes(Options{Store: store, Current: cur, Previous: prev, TTL: time.Hour, MaxAttempts: 5, Now: time.Now})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := context.Background()
	code, err := mk(oldKey).Issue(ctx, "register", "a@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mk(newKey).Verify(ctx, "register", "a@example.com", code); err == nil {
		t.Fatal("对照失效: 不认旧密钥时旧码本应无效")
	}
	if _, err := mk(newKey, oldKey).Verify(ctx, "register", "a@example.com", code); err != nil {
		t.Fatalf("旧密钥移进 Previous 之后, 在途的码应照常可用: %v", err)
	}
	// 新签的码只用当前密钥: 只认旧密钥的实例核对不了它
	code2, _ := mk(newKey, oldKey).Issue(ctx, "register", "b@example.com", "")
	if _, err := mk(oldKey).Verify(ctx, "register", "b@example.com", code2); err == nil {
		t.Fatal("签发用了旧密钥")
	}
}

func TestVerify_失败次数跨重发累计(t *testing.T) {
	now := time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)
	clock := now
	failures := newFakeFailures()
	c, err := NewCodes(Options{Store: newFakeStore(), Current: testPepper, TTL: 10 * time.Minute, MaxAttempts: 5,
		Failures: failures, FailureLimit: 3, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Issue(ctx, "recover_password", "u1", ""); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.Verify(ctx, "recover_password", "u1", "x"); reasonOf(err) != ReasonMismatch {
			t.Fatalf("前两次应为码不对, 得到 %v", err)
		}
	}
	// 重发一个新码: 失败次数不清零
	code, _ := c.Issue(ctx, "recover_password", "u1", "")
	if _, err := c.Verify(ctx, "recover_password", "u1", "x"); reasonOf(err) != ReasonExhausted {
		t.Fatalf("重发之后第 3 次失败应到累计上限, 得到 %v", err)
	}
	if _, err := c.Verify(ctx, "recover_password", "u1", code); reasonOf(err) != ReasonExhausted {
		t.Fatalf("累计到上限之后连新码也不认, 得到 %v", err)
	}
	// 别的用途、别的主体不受影响
	other, _ := c.Issue(ctx, "change_email", "u1", "")
	if _, err := c.Verify(ctx, "change_email", "u1", other); err != nil {
		t.Fatalf("累计按 (用途, 主体) 分开: %v", err)
	}
	// 窗口由计数的实现定 (门面按段排): 这里清掉代表新的一段从 0 起
	if err := failures.ResetFailures(ctx, FailureKey("recover_password", "u1")); err != nil {
		t.Fatal(err)
	}
	code, _ = c.Issue(ctx, "recover_password", "u1", "")
	if _, err := c.Verify(ctx, "recover_password", "u1", "x"); reasonOf(err) != ReasonMismatch {
		t.Fatalf("新的一段里应重新计数, 得到 %v", err)
	}
	// 认领成功清零 (校验通过、还没认领时不清: 认领输给了并发的另一方就不算成功)
	proof, err := c.Verify(ctx, "recover_password", "u1", code)
	if err != nil {
		t.Fatal(err)
	}
	if n := failures.count(FailureKey("recover_password", "u1")); n == 0 {
		t.Fatal("还没认领就清零了累计")
	}
	if _, err := c.Consume(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if n := failures.count(FailureKey("recover_password", "u1")); n != 0 {
		t.Fatalf("认领成功之后累计应清零, 还有 %d", n)
	}
}

func TestVerify_累计计数不可用时仍按行限制并带出错误(t *testing.T) {
	failures := newFakeFailures()
	failures.fail = true
	c, err := NewCodes(Options{Store: newFakeStore(), Current: testPepper, TTL: 10 * time.Minute, MaxAttempts: 2,
		Failures: failures, FailureLimit: 10, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	code, _ := c.Issue(ctx, "register", "a@example.com", "")
	_, err = c.Verify(ctx, "register", "a@example.com", "x")
	var ie *InvalidError
	if !errors.As(err, &ie) || ie.CountErr == nil {
		t.Fatalf("累计计数不可用要带出错误, 得到 %v", err)
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", "x"); reasonOf(err) != ReasonExhausted {
		t.Fatalf("按行的上限仍然生效, 得到 %v", err)
	}
	if _, err := c.Verify(ctx, "register", "a@example.com", code); err == nil {
		t.Fatal("试到按行的上限之后正确的码不应通过")
	}
}

func TestSetupCode(t *testing.T) {
	c, err := NewCodes(Options{Store: newFakeStore(), Current: testPepper, Format: FormatSetup, TTL: 24 * time.Hour, MaxAttempts: 5, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	code, err := c.Issue(ctx, "setup_password", "u1", "reset")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(code)
	if err != nil || len(raw) != 16 || len(code) != 26 {
		t.Fatalf("设定码应为 128 位随机数的 base32 (26 个字符): %q (%v)", code, err)
	}
	// 转抄时常见的写法: 小写、分组的连字符与空格
	typed := strings.ToLower(code[:4]) + "-" + code[4:13] + " " + code[13:]
	p, err := c.Verify(ctx, "setup_password", "u1", typed)
	if err != nil {
		t.Fatalf("不分大小写、忽略空格与连字符: %v", err)
	}
	if p.Payload != "reset" {
		t.Fatalf("附带数据 %q", p.Payload)
	}
	a, _ := GenerateSetupCode()
	b, _ := GenerateSetupCode()
	if a == b {
		t.Fatal("两次生成了同一个设定码")
	}
}

func TestConsume_伪造的凭据无效(t *testing.T) {
	c := newCodes(t, newFakeStore(), 5, nil)
	if _, err := c.Consume(context.Background(), Proof{Purpose: "register", Subject: "a"}); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("包外拼出来的凭据应当无效, 得到 %v", err)
	}
}
