package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 用户名注册时转成小写再存; 登录、凭设定码设口令、解锁都按提交的原文与规范写法各找一遍 (应用的表按字节比较时, 只拿原文去找
// 就找不到人)。

func TestUsername_照注册时的写法登录(t *testing.T) {
	ctx := context.Background()
	for _, written := range []string{"Alice", " alice", "ＡＬＩＣＥ"} {
		h := newHarness(t)
		if err := h.register(written, "alice@example.com"); err != nil {
			t.Fatal(err)
		}
		out, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: written, Email: "alice@example.com", Code: h.codeFor("alice@example.com"), Password: strongPassword})
		if err != nil {
			t.Fatal(err)
		}
		step, err := h.signIn(written, strongPassword)
		if err != nil {
			t.Fatalf("注册填 %q, 照原样登录: %v", written, err)
		}
		mustDone(t, step, err, out.UserID)
	}
}

// 存量的表里带大写的用户名照样找得到; Alice 与 alice 是两个人时以原文为准。
func TestUsername_原文优先(t *testing.T) {
	h := newHarness(t)
	upper, lower := h.user("Alice", "", "the upper one's passphrase"), h.user("alice", "", "the lower one's passphrase")
	step, err := h.signIn("Alice", "the upper one's passphrase")
	mustDone(t, step, err, upper)
	step, err = h.signIn("alice", "the lower one's passphrase")
	mustDone(t, step, err, lower)
	step, err = h.signIn("ALICE", "the lower one's passphrase") // 原文找不到人时才轮到规范写法
	mustDone(t, step, err, lower)
	only := h.user("Bob", "", strongPassword)
	step, err = h.signIn("Bob", strongPassword)
	mustDone(t, step, err, only)
}

// 策略收紧之前注册的短名字照样按规范写法找。
func TestUsername_不合现在长度规则的也找(t *testing.T) {
	h := newHarness(t)
	id := h.user("al", "", strongPassword)
	step, err := h.signIn("Al", strongPassword)
	mustDone(t, step, err, id)
}

func TestSetup_登录名是用户名的另一种写法(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "Dave"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), localaccount.SetupInvite, localaccount.SetupReturn))
	if err != nil {
		t.Fatal(err)
	}
	out.Identifier = "Dave"
	step, err := h.acceptSetup(out, strongPassword)
	mustDone(t, step, err, id)
}

// 换着大小写猜: 有没有这个账号、存成什么写法, 都计进同一个桶, 恰好在门槛处被限 (同一次失败在一个键上只计一回); 按另一种写法
// 解锁就都解开; 存储往返只看提交的内容。
func TestUsername_换写法的计数与往返(t *testing.T) {
	for _, stored := range []string{"alice", "Alice", ""} {
		for _, written := range [][]string{{"Alice"}, {"Alice", "aLICE"}} {
			t.Run(stored+"/"+written[len(written)-1], func(t *testing.T) { countForms(t, stored, written) })
		}
	}
}

func countForms(t *testing.T, stored string, written []string) {
	calls := &callCounter{}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Identifiers = countedIdentifiers{c.Identifiers, calls}
		c.LoginCounters = countedCounters{c.LoginCounters, calls}
		c.Passwords = countedPasswords{c.Passwords, calls}
	})
	if stored != "" {
		h.user(stored, "", strongPassword)
	}
	for i := range h.a.ThrottleRules().Threshold {
		calls.take()
		_, err := h.signIn(written[i%len(written)], "wrong passphrase")
		wantCode(t, err, localaccount.CodeInvalidCredentials)
		// 找人两次、标识、口令; 三个键各读一次、写一次, 来源读一次、写一次
		if n := calls.take(); n != 12 {
			t.Fatalf("第 %d 次: %d 次存储往返", i+1, n)
		}
	}
	for _, name := range []string{"Alice", "alice", "ALICE"} {
		_, err := h.signIn(name, strongPassword)
		wantCode(t, err, localaccount.CodeThrottled)
	}
	if err := h.a.Admin.Unlock(context.Background(), localaccount.Identifier{Kind: localaccount.IdentifierUsername, Value: "Alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.signIn("ALICE", strongPassword); localaccount.CodeOf(err) == localaccount.CodeThrottled {
		t.Error("解锁之后换一种写法仍被限")
	}
}

// 已登录的人再交口令 (改口令、近期认证) 与登录共用计数: 键里含存值的规范写法, 在这里错到门槛, 换一种写法登录同样被限。
func TestUsername_改口令时的计数含规范写法(t *testing.T) {
	h := newHarness(t)
	id := h.user("Alice", "", strongPassword)
	for range h.a.ThrottleRules().Threshold {
		_, err := h.change(id, "wrong passphrase", "the new passphrase", "")
		wantCode(t, err, localaccount.CodeInvalidCredentials)
	}
	for _, name := range []string{"Alice", "alice", "ALICE"} {
		_, err := h.signIn(name, strongPassword)
		wantCode(t, err, localaccount.CodeThrottled)
	}
	for _, key := range []string{"Alice", "alice"} {
		if st, err := h.counters.PeekCounter(context.Background(), localaccount.CounterLoginAccount, key); err != nil || st.Count != h.a.ThrottleRules().Threshold {
			t.Errorf("%s: %+v, %v", key, st, err)
		}
	}
}

// 用另一种写法 (按字节比较的表里找不到人的) 错到门槛, 计进了规范写法的键: 本人用邮箱找回之后, 那个键也清掉了。
func TestUsername_找回清掉规范写法的计数(t *testing.T) {
	h := newHarness(t)
	id := h.user("Alice", "alice@example.com", strongPassword)
	for range h.a.ThrottleRules().Threshold {
		_, err := h.signIn("aLICE", "wrong passphrase")
		wantCode(t, err, localaccount.CodeInvalidCredentials)
	}
	_, err := h.signIn("Alice", strongPassword)
	wantCode(t, err, localaccount.CodeThrottled)
	if _, err := h.recover("alice@example.com", h.startRecovery("alice@example.com"), "the new passphrase"); err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("Alice", "the new passphrase")
	mustDone(t, step, err, id)
}
