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

// 这次没取全资料 (ProfileIncomplete): 老用户空着的字段留原来的值, 名字不退回用户名; 给了的照常刷新。取全了、上游就是没给的,
// 照旧清空。
func TestProfile_没取全时留着原来的值(t *testing.T) {
	ctx := context.Background()
	old := account.UpstreamIdentity{Provider: "idp", Subject: "s-1", Email: "old@example.test", EmailVerified: true, Name: "Old",
		AvatarURL: "https://img.example.test/old.png"}
	for name, c := range map[string]struct {
		given account.UpstreamIdentity
		want  account.Profile
	}{
		"什么都没取到": {account.UpstreamIdentity{ProfileIncomplete: true},
			account.Profile{Email: "old@example.test", EmailVerified: true, Name: "Old", AvatarURL: "https://img.example.test/old.png"}},
		"只知道邮箱": {account.UpstreamIdentity{ProfileIncomplete: true, Email: "new@example.test"},
			account.Profile{Email: "new@example.test", Name: "Old", AvatarURL: "https://img.example.test/old.png"}},
		"只知道名字": {account.UpstreamIdentity{ProfileIncomplete: true, Name: "New"},
			account.Profile{Email: "old@example.test", EmailVerified: true, Name: "New", AvatarURL: "https://img.example.test/old.png"}},
		"对照: 取全了, 上游没给": {account.UpstreamIdentity{}, account.Profile{Name: "old"}},
	} {
		t.Run(name, func(t *testing.T) {
			svc := account.NewService(account.NewMemoryStore())
			if _, _, err := svc.SignInWithUpstream(ctx, old); err != nil {
				t.Fatal(err)
			}
			c.given.Provider, c.given.Subject = old.Provider, old.Subject
			u, _, err := svc.SignInWithUpstream(ctx, c.given)
			if err != nil {
				t.Fatal(err)
			}
			if got := (account.Profile{Email: u.Email, EmailVerified: u.EmailVerified, Name: u.Name, AvatarURL: u.AvatarURL}); got != c.want {
				t.Errorf("刷新之后 %+v\n期望 %+v", got, c.want)
			}
		})
	}
}

// 第一次登录就没取全: 照样建号; 下次取全了再补上。准入看得到这次没取全, 分得出「没有邮箱」与「这次没取到」。
func TestProfile_没取全的新账号(t *testing.T) {
	ctx := context.Background()
	var asked []account.UpstreamIdentity
	svc := account.NewService(account.NewMemoryStore(), account.WithPolicy(account.Policy{
		Username: account.NoUsername,
		Admit:    func(_ context.Context, id account.UpstreamIdentity) bool { asked = append(asked, id); return true },
	}))
	id := account.UpstreamIdentity{Provider: "idp", Subject: "s-1", ProfileIncomplete: true}
	u, created, err := svc.SignInWithUpstream(ctx, id)
	if err != nil || !created || u.Email != "" || u.Name != "" {
		t.Fatalf("第一次: (%+v, %v, %v)", u, created, err)
	}
	if len(asked) != 1 || !asked[0].ProfileIncomplete {
		t.Errorf("准入拿到 %+v, 期望看得到没取全", asked)
	}
	full := account.UpstreamIdentity{Provider: "idp", Subject: "s-1", Email: "a@example.test", EmailVerified: true, Name: "A"}
	if u, _, err = svc.SignInWithUpstream(ctx, full); err != nil || u.Email != full.Email || !u.EmailVerified || u.Name != "A" {
		t.Errorf("下次取全了: (%+v, %v)", u, err)
	}
}
