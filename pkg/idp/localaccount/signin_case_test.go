package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// caseInsensitiveNames 应用的用户表按不分大小写、忽略尾部空格的排序规则找用户名 (MySQL 的默认排序规则就是):
// Alice、「alice 」也找到 alice。
type caseInsensitiveNames struct{ localaccount.IdentifierStore }

func (s caseInsensitiveNames) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	if id.Kind == localaccount.IdentifierUsername {
		id.Value = strings.TrimRight(strings.ToLower(id.Value), " ")
	}
	return s.IdentifierStore.FindByIdentifier(ctx, id)
}

// 表不分大小写时, 换着写法猜同一个账号: 都计进这个账号的桶 (存值), 账号维度照样在门槛处限住 (口令对了也拒绝);
// 被限之后的请求不再给任何一个键计数。尾部空格这类大小写折叠管不到的写法, 靠的是「找到账号就计进存值」。
func TestSignIn_换大小写不绕过账号维度(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = caseInsensitiveNames{c.Identifiers} })
	id := h.user("alice", "alice@example.com", strongPassword)
	if step, err := h.signIn("Alice", strongPassword); err != nil || step.Done == nil || step.Done.UserID != id {
		t.Fatalf("对照: 表不分大小写, Alice 应登进 alice: %v", err)
	}
	variants := []string{"Alice", "alice ", "ALICE", "alice  ", "aLiCe", "Alice   "}
	threshold := h.a.ThrottleRules().Threshold
	for i := range threshold {
		if _, err := h.signIn(variants[i%len(variants)], "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
			t.Fatalf("第 %d 次: %v", i+1, err)
		}
	}
	_, err := h.signIn("ALiCE", strongPassword)
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionAccount {
		t.Fatalf("应是账号维度: %+v", e)
	}
	if _, err := h.signIn("alice", strongPassword); localaccount.CodeOf(err) != localaccount.CodeThrottled {
		t.Fatalf("存值本身也被限: %v", err)
	}
	if _, err := h.signIn("alice    ", "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeThrottled {
		t.Fatalf("没用过的写法也被限: %v", err)
	}
	if st, _ := h.counters.PeekCounter(context.Background(), localaccount.CounterLoginAccount, "alice    "); st.Count != 0 {
		t.Fatalf("被限的请求不该再给任何一个键计数: %+v", st)
	}
}

// 不存在的名字换着大小写试, 与存在的账号走同样的计数: 一种写法错到门槛之后, 另一种写法同样被限 —— 被限与否不泄露
// 这个名字的某种写法对应着账号。
func TestSignIn_不存在的名字换大小写同样被限(t *testing.T) {
	for name, existing := range map[string]bool{"有这个账号": true, "没有这个账号": false} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = caseInsensitiveNames{c.Identifiers} })
			if existing {
				h.user("bob", "bob@example.com", strongPassword)
			}
			for range h.a.ThrottleRules().Threshold {
				if _, err := h.signIn("BOB", "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
					t.Fatal(err)
				}
			}
			for _, v := range []string{"Bob", "bob"} {
				if _, err := h.signIn(v, "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeThrottled {
					t.Fatalf("%s: 应被限, 得到 %v", v, err)
				}
			}
			// 只限这个名字的各种写法, 别的名字不受牵连
			if _, err := h.signIn("Carl", "wrong passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
				t.Fatalf("别的名字不该被限: %v", err)
			}
		})
	}
}

// 找回完成之后, 换大小写累计出的锁也一并解开 (清零的键含大小写折叠之后的那个)。
func TestSignIn_找回清掉换大小写累计的锁(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = caseInsensitiveNames{c.Identifiers} })
	id := h.user("carol", "carol@example.com", strongPassword)
	for _, v := range []string{"carol", "CAROL"} {
		for range h.a.ThrottleRules().Threshold {
			if _, err := h.signIn(v, "wrong passphrase"); err == nil {
				t.Fatal("口令不对却登进去了")
			}
		}
	}
	ctx := context.Background()
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "carol@example.com"}); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("carol@example.com")
	if _, err := h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "carol@example.com", Code: code, NewPassword: "carol's new passphrase"}); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"carol", "Carol"} {
		step, err := h.signIn(v, "carol's new passphrase")
		mustDone(t, step, err, id)
	}
}
