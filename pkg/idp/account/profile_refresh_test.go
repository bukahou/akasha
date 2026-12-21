package account_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 每次经上游登录, 资料等于这次上游给的: 邮箱与是否已验证、名字照样覆盖; 上游没给名字时退回用户名, 没给头像就清空;
// 给了照常刷新。
func TestProfile_每次上游登录覆盖资料(t *testing.T) {
	ctx := context.Background()
	svc := account.NewService(account.NewMemoryStore())
	first := account.UpstreamIdentity{Provider: "google", Subject: "s-1", Email: "old@example.com", EmailVerified: true,
		Name: "Old", AvatarURL: "https://img.example.test/old.png"}
	if _, _, err := svc.SignInWithUpstream(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Email, second.EmailVerified, second.Name = "new@example.org", false, "New"
	u, _, err := svc.SignInWithUpstream(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "new@example.org" || u.EmailVerified || u.Name != "New" {
		t.Errorf("邮箱与名字没有按上游覆盖: (%q, %v, %q)", u.Email, u.EmailVerified, u.Name)
	}
	// 这次上游只给了编号 (没要 profile 范围, 或用户在上游没填)
	bare := account.UpstreamIdentity{Provider: first.Provider, Subject: first.Subject, Email: second.Email}
	if u, _, err = svc.SignInWithUpstream(ctx, bare); err != nil {
		t.Fatal(err)
	}
	if u.Name != u.Username || u.AvatarURL != "" {
		t.Errorf("上游没给名字与头像之后: (%q, %q), 期望 (%q, \"\")", u.Name, u.AvatarURL, u.Username)
	}
	// 上游给了: 照常刷新
	given := bare
	given.Name, given.AvatarURL = "Given", "https://img.example.test/new.png"
	if u, _, err = svc.SignInWithUpstream(ctx, given); err != nil {
		t.Fatal(err)
	}
	if u.Name != "Given" || u.AvatarURL != "https://img.example.test/new.png" {
		t.Errorf("上游给了名字与头像, 没有刷新: (%q, %q)", u.Name, u.AvatarURL)
	}
}
