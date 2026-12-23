package sociallogin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// sharedTableStore 与本地账号共用一张用户表的存储: 用户名整张表唯一, 而 ExistsUsername 只看得见第三方账号。
type sharedTableStore struct {
	*account.MemoryStore
	localUsernames map[string]bool
}

func (s sharedTableStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if s.localUsernames[u.Username] {
		return errors.New("duplicate key: username")
	}
	return s.MemoryStore.CreateUserWithIdentity(ctx, u, fi)
}

// 没给起名规则: 不起用户名。邮箱前缀恰好是某个本地账号的用户名的人照样登得进来; 名字用上游给的。
func TestSignIn_默认不起用户名(t *testing.T) {
	user := newUser("nameless-")
	store := sharedTableStore{account.NewMemoryStore(), map[string]bool{strings.ToLower(user.Key): true}}
	h := newHarness(t, func(_ *harness, c *Config) { c.Accounts = store })
	h.signIn(t, conformance.NewBrowser(t, nil), user, "")
	s := h.lastSignIn(t)
	if s.User.Username != "" || s.User.Name != user.Name {
		t.Errorf("用户名 %q、名字 %q; 期望没有用户名, 名字 %q", s.User.Username, s.User.Name, user.Name)
	}
}

// 要库起名的应用给 account.GenerateUsername。
func TestSignIn_给了起名规则就起(t *testing.T) {
	h := newHarness(t, func(_ *harness, c *Config) { c.Policy.Username = account.GenerateUsername })
	user := newUser("named-")
	h.signIn(t, conformance.NewBrowser(t, nil), user, "")
	if got, want := h.lastSignIn(t).User.Username, strings.ToLower(user.Key); got != want {
		t.Errorf("用户名 %q, 期望邮箱前缀 %q", got, want)
	}
}
