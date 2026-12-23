package localaccount_test

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// namelessCreator 建了号却没交回编号。
type namelessCreator struct{ localaccount.LocalUserCreator }

func (c namelessCreator) CreateLocalUser(ctx context.Context, u localaccount.NewLocalUser) (account.UserID, error) {
	_, err := c.LocalUserCreator.CreateLocalUser(ctx, u)
	return "", err
}

// 应用建号没有交回编号: 每条建号的路都当配置错误, 不拿空编号去写口令、读用户 (读得出来的话会落到别的账号上)。
func TestCreate_应用没交回编号(t *testing.T) {
	ctx := context.Background()
	for name, create := range map[string]func(h *harness) error{
		"自助注册": func(h *harness) error {
			if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Email: "new@example.com", Username: "newcomer"}); err != nil {
				t.Fatal(err)
			}
			_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Email: "new@example.com", Username: "newcomer",
				Code: h.codeFor("new@example.com"), Password: strongPassword})
			return err
		},
		"管理员建号": func(h *harness) error {
			_, err := h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "newcomer"})
			return err
		},
		"启动时建号": func(h *harness) error {
			_, err := h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "root", Password: strongPassword})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			writes := &savedFor{}
			h := newHarness(t, func(c *localaccount.Config) {
				c.Creator = namelessCreator{c.Creator}
				writes.PasswordStore, c.Passwords = c.Passwords, writes
			})
			wantCode(t, create(h), localaccount.CodeMisconfigured)
			if len(writes.ids) != 0 {
				t.Errorf("给编号 %q 写了口令", writes.ids)
			}
		})
	}
}

// savedFor 记下给谁写过口令。
type savedFor struct {
	localaccount.PasswordStore
	ids []account.UserID
}

func (s *savedFor) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	s.ids = append(s.ids, id)
	return s.PasswordStore.SavePassword(ctx, id, oldHash, rec)
}
