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

// 有本地登录方式的账号: 上游没给的名字与头像不清空 (给了照常刷新)。只有上游方式的、没有本地账号模块的 (托管形、
// 只嵌 Engine) 照旧: 名字退回用户名, 头像清空。
func TestProfile_有本地登录方式的账号上游没给的名字头像不清空(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		local func(context.Context, account.UserID) (int, error)
		keep  bool
	}{
		"有口令":            {func(context.Context, account.UserID) (int, error) { return 1, nil }, true},
		"数不清":            {func(context.Context, account.UserID) (int, error) { return 0, errors.New("口令存储不可用") }, true},
		"只有上游方式":         {func(context.Context, account.UserID) (int, error) { return 0, nil }, false},
		"没有本地账号模块 (托管形)": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			svc := account.NewService(account.NewMemoryStore(), account.WithPolicy(account.Policy{
				Local: account.LocalAccountHooks{SignInMethods: c.local},
			}))
			first := account.UpstreamIdentity{Provider: "google", Subject: "s-1", Email: "a@example.com", EmailVerified: true,
				Name: "Old", AvatarURL: "https://img.example.test/old.png"}
			u, _, err := svc.SignInWithUpstream(ctx, first)
			if err != nil {
				t.Fatal(err)
			}
			// 这次上游只给了编号 (没要 profile 范围, 或用户在上游没填)
			bare := account.UpstreamIdentity{Provider: first.Provider, Subject: first.Subject, Email: first.Email, EmailVerified: true}
			if u, _, err = svc.SignInWithUpstream(ctx, bare); err != nil {
				t.Fatal(err)
			}
			wantName, wantAvatar := u.Username, ""
			if c.keep {
				wantName, wantAvatar = "Old", "https://img.example.test/old.png"
			}
			if u.Name != wantName || u.AvatarURL != wantAvatar {
				t.Errorf("上游没给名字与头像之后: (%q, %q), 期望 (%q, %q)", u.Name, u.AvatarURL, wantName, wantAvatar)
			}
			// 上游给了: 照常刷新
			given := bare
			given.Name, given.AvatarURL = "New", "https://img.example.test/new.png"
			if u, _, err = svc.SignInWithUpstream(ctx, given); err != nil {
				t.Fatal(err)
			}
			if u.Name != "New" || u.AvatarURL != "https://img.example.test/new.png" {
				t.Errorf("上游给了名字与头像, 没有刷新: (%q, %q)", u.Name, u.AvatarURL)
			}
		})
	}
}
