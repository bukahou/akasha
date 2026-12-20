package verification

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

var testPepper = []byte("test-pepper-at-least-16-bytes")

func newCodes(t *testing.T, store Store, max int, now func() time.Time) *Codes {
	t.Helper()
	if now == nil {
		now = time.Now
	}
	c, err := NewCodes(store, testPepper, 10*time.Minute, max, now)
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
	if err := c.Consume(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if err := c.Consume(ctx, proof); !errors.Is(err, ErrAlreadyConsumed) {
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
	if store.seq != 0 {
		t.Fatal("对不存在的主体不该写任何东西")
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

func TestVerify_计次失败时仍是码无效并带出存储错误(t *testing.T) {
	store := newFakeStore()
	c := newCodes(t, store, 5, nil)
	ctx := context.Background()
	if _, err := c.Issue(ctx, "register", "a@example.com", ""); err != nil {
		t.Fatal(err)
	}
	store.failBump = true
	_, err := c.Verify(ctx, "register", "a@example.com", "x")
	var ie *InvalidError
	if !errors.As(err, &ie) || ie.CountErr == nil {
		t.Fatalf("计次失败必须带出存储错误 (门面要留痕), 得到 %v", err)
	}
}

func TestHash_密钥不同则哈希不同(t *testing.T) {
	a := Hash([]byte("pepper-number-one-16b"), "register", "s", "123456")
	b := Hash([]byte("pepper-number-two-16b"), "register", "s", "123456")
	if bytes.Equal(a, b) {
		t.Fatal("不同密钥得到同一个哈希")
	}
}

func TestNewCodes_密钥必填且够长(t *testing.T) {
	if _, err := NewCodes(newFakeStore(), []byte("short"), time.Minute, 5, time.Now); !errors.Is(err, ErrConfig) {
		t.Fatal("短密钥应拒绝构造: 库泄露时 10^6 种的码靠它撑着")
	}
}

func TestConsume_伪造的凭据无效(t *testing.T) {
	c := newCodes(t, newFakeStore(), 5, nil)
	if err := c.Consume(context.Background(), Proof{Purpose: "register", Subject: "a"}); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("包外拼出来的凭据应当无效, 得到 %v", err)
	}
}
