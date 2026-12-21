package account_test

import (
	"context"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 有本地登录方式的账号, 上游登录不覆盖它的邮箱 (名字、头像照常刷新); 只有上游方式的照旧覆盖;
// 没有本地账号模块 (托管形、只嵌 Engine) 时行为与原来相同。
func TestProfile_有本地登录方式的账号不被上游覆盖邮箱(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		local     func(context.Context, account.UserID) (int, error)
		keepEmail bool
	}{
		"有口令":            {func(context.Context, account.UserID) (int, error) { return 1, nil }, true},
		"只有上游方式":         {func(context.Context, account.UserID) (int, error) { return 0, nil }, false},
		"数不清":            {func(context.Context, account.UserID) (int, error) { return 0, errors.New("口令存储不可用") }, true},
		"没有本地账号模块 (托管形)": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			svc := account.NewService(account.NewMemoryStore(), account.WithPolicy(account.Policy{
				Local: account.LocalAccountHooks{SignInMethods: c.local},
			}))
			first := account.UpstreamIdentity{Provider: "google", Subject: "s-1", Email: "old@example.com", EmailVerified: true, Name: "Old"}
			if _, _, err := svc.SignInWithUpstream(ctx, first); err != nil {
				t.Fatal(err)
			}
			second := first
			second.Email, second.EmailVerified, second.Name = "new@example.org", false, "New"
			u, _, err := svc.SignInWithUpstream(ctx, second)
			if err != nil {
				t.Fatal(err)
			}
			wantEmail, wantVerified := "new@example.org", false
			if c.keepEmail {
				wantEmail, wantVerified = "old@example.com", true
			}
			if u.Email != wantEmail || u.EmailVerified != wantVerified {
				t.Errorf("邮箱 = (%q, %v), 期望 (%q, %v)", u.Email, u.EmailVerified, wantEmail, wantVerified)
			}
			if u.Name != "New" {
				t.Errorf("名字没有刷新: %q", u.Name)
			}
		})
	}
}
