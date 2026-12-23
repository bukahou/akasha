package account_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// strictStore 像严格模式的数据库那样, 超过列宽 (按字数) 就拒绝写入。
type strictStore struct{ *account.MemoryStore }

func (s strictStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if err := tooWide(account.Profile{Email: u.Email, Name: u.Name, AvatarURL: u.AvatarURL}, u.Username, fi.Email); err != nil {
		return err
	}
	return s.MemoryStore.CreateUserWithIdentity(ctx, u, fi)
}

func (s strictStore) UpdateProfile(ctx context.Context, id account.UserID, p account.Profile) error {
	if err := tooWide(p, "", ""); err != nil {
		return err
	}
	return s.MemoryStore.UpdateProfile(ctx, id, p)
}

type tooWideError string

func (e tooWideError) Error() string { return "超过列宽: " + string(e) }

func tooWide(p account.Profile, username, identityEmail string) error {
	for _, c := range []struct {
		column, value string
		limit         int
	}{
		{"email", p.Email, 255}, {"identity email", identityEmail, 255}, {"name", p.Name, 128},
		{"avatar_url", p.AvatarURL, 500}, {"username", username, 64},
	} {
		if utf8.RuneCountInString(c.value) > c.limit {
			return tooWideError(c.column)
		}
	}
	return nil
}

func newStrictService() (*account.Service, strictStore) {
	store := strictStore{account.NewMemoryStore()}
	return account.NewService(store, account.WithLogger(slog.New(slog.DiscardHandler))), store
}

const avatarBase = "https://img.example.test/"

// 上游给的资料放不进列里: 第一次登录照样建得成号, 名字按字截短, 头像与邮箱当没给。
func TestProfile_放不下的资料不挡住第一次登录(t *testing.T) {
	longAvatar := avatarBase + strings.Repeat("a", 501-len(avatarBase))
	fullAvatar := avatarBase + strings.Repeat("a", 500-len(avatarBase))
	longEmail := strings.Repeat("a", 256-len("@example.test")) + "@example.test"
	fullEmail := longEmail[1:]
	cases := map[string]struct {
		in   account.UpstreamIdentity
		want account.Profile
	}{
		"头像网址过长":          {account.UpstreamIdentity{Name: "A", AvatarURL: longAvatar}, account.Profile{Name: "A"}},
		"头像网址刚好":          {account.UpstreamIdentity{Name: "A", AvatarURL: fullAvatar}, account.Profile{Name: "A", AvatarURL: fullAvatar}},
		"头像不是 http(s)":    {account.UpstreamIdentity{Name: "A", AvatarURL: "javascript:alert(1)"}, account.Profile{Name: "A"}},
		"头像是 data 网址":     {account.UpstreamIdentity{Name: "A", AvatarURL: "data:image/png;base64,AAAA"}, account.Profile{Name: "A"}},
		"头像没有主机":          {account.UpstreamIdentity{Name: "A", AvatarURL: "https:///x.png"}, account.Profile{Name: "A"}},
		"头像是别的协议":         {account.UpstreamIdentity{Name: "A", AvatarURL: "ftp://img.example.test/x.png"}, account.Profile{Name: "A"}},
		"头像是相对地址":         {account.UpstreamIdentity{Name: "A", AvatarURL: "/x.png"}, account.Profile{Name: "A"}},
		"头像是明文 http":      {account.UpstreamIdentity{Name: "A", AvatarURL: "http://img.example.test/x.png"}, account.Profile{Name: "A", AvatarURL: "http://img.example.test/x.png"}},
		"名字过长 (多字节)":      {account.UpstreamIdentity{Name: strings.Repeat("名", 129)}, account.Profile{Name: strings.Repeat("名", 128)}},
		"名字按字数算 (字节超过上限)": {account.UpstreamIdentity{Name: strings.Repeat("名", 100)}, account.Profile{Name: strings.Repeat("名", 100)}},
		"邮箱与头像按字数算": {account.UpstreamIdentity{Name: "A", Email: strings.Repeat("名", 200) + "@example.test", AvatarURL: avatarBase + strings.Repeat("名", 300)},
			account.Profile{Name: "A", Email: strings.Repeat("名", 200) + "@example.test", AvatarURL: avatarBase + strings.Repeat("名", 300)}},
		"名字刚好":     {account.UpstreamIdentity{Name: strings.Repeat("名", 128)}, account.Profile{Name: strings.Repeat("名", 128)}},
		"名字里有控制字符": {account.UpstreamIdentity{Name: "A\x00li\nce\u0085"}, account.Profile{Name: "Alice"}},
		"截在连接符上":   {account.UpstreamIdentity{Name: strings.Repeat("a", 127) + "\u200d\U0001F466"}, account.Profile{Name: strings.Repeat("a", 127)}},
		"邮箱过长":     {account.UpstreamIdentity{Name: "A", Email: longEmail, EmailVerified: true}, account.Profile{Name: "A"}},
		"邮箱刚好":     {account.UpstreamIdentity{Name: "A", Email: fullEmail, EmailVerified: true}, account.Profile{Name: "A", Email: fullEmail, EmailVerified: true}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			svc, store := newStrictService()
			c.in.Provider, c.in.Subject = "idp", "s-1"
			u, created, err := svc.SignInWithUpstream(context.Background(), c.in)
			if err != nil || !created {
				t.Fatalf("第一次登录 → (%v, %v)", created, err)
			}
			got, err := store.GetUserByID(context.Background(), u.ID)
			if err != nil || got == nil {
				t.Fatal(got, err)
			}
			if p := (account.Profile{Email: got.Email, EmailVerified: got.EmailVerified, Name: got.Name, AvatarURL: got.AvatarURL}); p != c.want {
				t.Errorf("存下的资料 %+v\n期望 %+v", p, c.want)
			}
		})
	}
}

// 老用户: 放不下的当没给, 原来的值留着; 真的没给的照旧清空 (见 TestProfile_每次上游登录覆盖资料)。
func TestProfile_放不下的不覆盖老用户原来的值(t *testing.T) {
	ctx := context.Background()
	svc, _ := newStrictService()
	first := account.UpstreamIdentity{Provider: "idp", Subject: "s-1", Email: "old@example.test", EmailVerified: true, Name: "Old",
		AvatarURL: avatarBase + "old.png"}
	if _, _, err := svc.SignInWithUpstream(ctx, first); err != nil {
		t.Fatal(err)
	}
	again := first
	again.Name = "New"
	again.Email, again.EmailVerified = strings.Repeat("a", 300)+"@example.test", false
	again.AvatarURL = avatarBase + strings.Repeat("a", 600)
	u, _, err := svc.SignInWithUpstream(ctx, again)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "New" || u.Email != first.Email || !u.EmailVerified || u.AvatarURL != first.AvatarURL {
		t.Errorf("放不下的资料覆盖了原来的值, 或挡住了别的资料的刷新: %+v", *u)
	}
	again.Name = "\x00\n"
	if u, _, err = svc.SignInWithUpstream(ctx, again); err != nil || u.Name != "New" {
		t.Errorf("名字只有控制字符: (%q, %v), 期望保持 New", u.Name, err)
	}
}

// 用不了的资料留一条痕: 只有列名, 没有值。都用得了时不留。
func TestProfile_用不了的留一条日志(t *testing.T) {
	logs := &bytes.Buffer{}
	svc := account.NewService(account.NewMemoryStore(), account.WithLogger(slog.New(slog.NewTextHandler(logs, nil))))
	id := account.UpstreamIdentity{Provider: "idp", Subject: "secret-subject", Name: "\x00", Email: "secret-mail" + strings.Repeat("a", 300),
		AvatarURL: "javascript:secret-avatar"}
	for i := range 2 { // 建号与再登录各留一条
		logs.Reset()
		if _, _, err := svc.SignInWithUpstream(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		got := logs.String()
		if strings.Count(got, "account.profile_unusable") != 1 || !strings.Contains(got, `fields="[email name avatar_url]"`) {
			t.Errorf("第 %d 次登录的日志没写清哪些用不了:\n%s", i+1, got)
		}
		if strings.Contains(got, "secret-") {
			t.Errorf("第 %d 次登录的日志带出了值:\n%s", i+1, got)
		}
	}
	logs.Reset()
	id.Name, id.Email, id.AvatarURL = "A", "a@example.test", avatarBase+"a.png"
	if _, _, err := svc.SignInWithUpstream(context.Background(), id); err != nil || strings.Contains(logs.String(), "account.profile_unusable") {
		t.Errorf("都用得了却留了痕 (%v):\n%s", err, logs)
	}
}
