package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 注册时域名转成小写与 xn-- 再存; 用户照注册时的写法 (浏览器记住的也是它) 登录、凭设定码设口令, 都找得到。
func TestIdentifiers_按注册时的写法找得到(t *testing.T) {
	ctx := context.Background()
	for _, written := range []string{"bob@Example.com", "taro@例え.テスト", " bob@example.com "} {
		h := newHarness(t)
		if err := h.register("bob", written); err != nil {
			t.Fatal(err)
		}
		h.wait()
		stored := h.box.all()[0].To
		if _, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "bob", Email: written, Code: h.codeFor(stored), Password: strongPassword}); err != nil {
			t.Fatal(err)
		}
		step, err := h.signIn(written, strongPassword)
		if err != nil || step.Done == nil {
			t.Errorf("注册写 %q (存成 %q), 照原样登录: %v", written, stored, err)
		}
	}
}

// 邀请发到还没验证的邮箱、或重置发到验证过的: 本人报的登录名是另一种写法, 照样认。
func TestSetup_登录名是另一种写法的邮箱(t *testing.T) {
	ctx := context.Background()
	for _, verified := range []bool{false, true} {
		h := newHarness(t, func(c *localaccount.Config) {
			c.Policy.Identifiers, c.Policy.UsernameRequired = []localaccount.IdentifierKind{localaccount.IdentifierEmail}, false
		})
		id, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Email: "taro@例え.テスト", EmailVerified: verified})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupInvite, Delivery: localaccount.SetupSend}); err != nil {
			t.Fatal(err)
		}
		code := h.box.all()[0].Code
		if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "taro@例え.テスト", Code: code, Password: strongPassword}); err != nil {
			t.Errorf("邮箱已验证 = %v: %v", verified, err)
		}
	}
}

// 换着域名的写法猜: 有没有这个账号都计进同一个桶、同样在门槛处被限 (大小写不同、按字节比较的表里找不到人的写法也是);
// 管理员按其中一种写法解锁就都解开。
func TestSignIn_换域名写法不绕过账号维度(t *testing.T) {
	variants := []string{"taro@例え.テスト", "taro@XN--R8JZ45G.xn--zckzah", "TARO@例え.テスト", "taro@xn--r8jz45g.XN--ZCKZAH"}
	for name, existing := range map[string]bool{"有这个账号": true, "没有这个账号": false} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if existing {
				h.user("taro", "taro@xn--r8jz45g.xn--zckzah", strongPassword)
			}
			for i := range h.a.ThrottleRules().Threshold {
				_, err := h.signIn(variants[i%2], "wrong passphrase")
				wantCode(t, err, localaccount.CodeInvalidCredentials)
			}
			for _, v := range variants {
				_, err := h.signIn(v, strongPassword)
				wantCode(t, err, localaccount.CodeThrottled)
			}
			if err := h.a.Admin.Unlock(context.Background(), localaccount.Identifier{Kind: localaccount.IdentifierEmail, Value: variants[1]}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.signIn(variants[2], strongPassword); localaccount.CodeOf(err) == localaccount.CodeThrottled {
				t.Error("解锁之后换一种写法仍被限")
			}
		})
	}
}

func (h *harness) register(username, email string) error {
	return h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: username, Email: email})
}
