package account_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// nameStore 只记用户名的存储 (用集合查; 建一万个账号时内存存储逐个扫太慢)。
type nameStore struct {
	account.Store
	names map[string]bool
}

func (s *nameStore) GetIdentity(context.Context, string, string) (*account.FederatedIdentity, error) {
	return nil, nil
}

func (s *nameStore) ExistsUsername(_ context.Context, name string) (bool, error) {
	return s.names[name], nil
}

func (s *nameStore) CreateUserWithIdentity(_ context.Context, u *account.User, _ *account.FederatedIdentity) error {
	if s.names[u.Username] || u.Username == "" || len(u.Username) > 64 {
		return fmt.Errorf("用户名 %q 建不了", u.Username)
	}
	s.names[u.Username] = true
	u.ID = account.UserID(fmt.Sprint(len(s.names)))
	return nil
}

// 一万多个基名相同的人 (上游不给邮箱、名字清洗之后是空的) 都建得成号。
func TestUsername_同名的人再多也建得成号(t *testing.T) {
	s := &nameStore{names: map[string]bool{}}
	svc := account.NewService(s, account.WithLogger(slog.New(slog.DiscardHandler)))
	for i := range 12000 {
		id := account.UpstreamIdentity{Provider: "idp", Subject: fmt.Sprint(i), Name: "山田太郎"}
		if _, _, err := svc.SignInWithUpstream(context.Background(), id); err != nil {
			t.Fatalf("第 %d 个同名的人建不成号: %v", i+1, err)
		}
	}
}

// 后缀占满时逐次加长, 总长不超过上限。
func TestUsername_后缀逐次加长(t *testing.T) {
	var asked []string
	taken := func(name string) (bool, error) { asked = append(asked, name); return true, nil }
	base := strings.Repeat("a", 40)
	if name, err := account.GenerateUsername(context.Background(), account.UpstreamIdentity{Provider: "idp", Name: base}, taken); err == nil {
		t.Fatalf("全部被占还起出了 %q", name)
	}
	var widths []int
	for _, name := range asked {
		widths = append(widths, len(name)-32)
		if len(name) > account.MaxUsernameLength {
			t.Errorf("%q 超过上限", name)
		}
	}
	if fmt.Sprint(widths) != "[0 5 7 9 11]" { // 下划线 + 4、6、8、10 位
		t.Errorf("各次尝试比基名多出的长度 %v", widths)
	}
}

// 没有邮箱和名字时由上游的身份键起名: 同样先清洗、限长 (身份键可以是网址)。
func TestUsername_由身份键起名(t *testing.T) {
	free := func(string) (bool, error) { return false, nil }
	for provider, want := range map[string]string{
		"google":                   "google_user",
		"https://idp.example.test": "httpsidpexampletest_user",
		"https://" + strings.Repeat("long-", 20) + "idp.example.test": "httpslong-long-long-long-lo_user",
		"::": "user",
	} {
		got, err := account.GenerateUsername(context.Background(), account.UpstreamIdentity{Provider: provider}, free)
		if err != nil || got != want {
			t.Errorf("身份键 %q → (%q, %v), 期望 %q", provider, got, err, want)
		}
	}
}
