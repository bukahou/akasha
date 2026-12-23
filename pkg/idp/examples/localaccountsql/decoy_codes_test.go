package localaccountsql_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// nobody 一张空的用户表。
type nobody struct{}

func (nobody) GetLocalUser(context.Context, account.UserID) (*account.User, error) { return nil, nil }
func (nobody) FindByIdentifier(context.Context, localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	return localaccount.IdentifierOwner{}, false, nil
}
func (nobody) ListIdentifiers(context.Context, account.UserID) ([]localaccount.IdentifierInfo, error) {
	return nil, nil
}
func (nobody) SaveIdentifier(context.Context, account.UserID, localaccount.IdentifierInfo) error {
	return errors.New("没有这个账号")
}

// silent 不投递 (这里走不到发信)。
type silent struct{}

func (silent) SendMessage(context.Context, messages.Message) error { return nil }

// 没有这个账号时交错码, 照样给占位的行计次 (往返与提交的次数同有账号时一样): 各种库都写得进、计得上; 换着地址灌, 行数有上限。
func TestCodes_没有账号时计在占位的行上(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			s, err := sqlstore.NewStore(db, b.d)
			if err != nil {
				t.Fatal(err)
			}
			a, err := localaccount.NewAccounts(localaccount.Config{
				Users: nobody{}, Identifiers: nobody{}, Passwords: s, LoginCounters: s, Codes: s, Messages: silent{},
				Keys: localaccount.KeyRing{Codes: localaccount.KeySet{Current: make([]byte, 32)}},
				Policy: localaccount.Policy{
					Password: localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1},
					Login:    localaccount.LoginPolicy{SourceDimension: localaccount.SourceDimensionOff},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			guess := func(address string) {
				t.Helper()
				_, err := a.Recovery.Complete(t.Context(), localaccount.RecoveryCompletion{Address: address, Code: "000000", NewPassword: "correct horse battery staple"})
				if !errors.Is(err, localaccount.CodeInvalidCode) {
					t.Fatalf("%s: %v", address, err)
				}
			}
			for range 4 {
				guess("nobody@example.com")
			}
			if n := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_codes"); n != 1 {
				t.Fatalf("同一个地址应只占一行, 得到 %d", n)
			}
			if n := dbtest.CountRows(t, db, "SELECT attempts FROM idp_local_codes"); n != 3 {
				t.Fatalf("头一次写那一行, 之后 3 次应都计上, 得到 %d", n)
			}
			for i := range 60 {
				guess(fmt.Sprintf("nobody-%d@example.com", i))
			}
			codes, counters := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_codes"), dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_counters")
			if codes > 16 || counters > 32 {
				t.Errorf("61 个地址占了 %d 行码、%d 行计数, 应有上限", codes, counters)
			}
		})
	}
}
