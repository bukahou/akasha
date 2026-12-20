package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

func TestNewAccounts_会话一整块(t *testing.T) {
	users := account.NewMemoryStore()
	issue := func(context.Context, localaccount.SessionInfo, time.Time) (string, time.Time, error) {
		return "", time.Time{}, nil
	}
	a, err := localaccount.NewAccounts(localaccount.Config{Users: users, Sessions: memstore.NewSessions(), Epochs: memstore.NewEpochs(), IssueAccess: issue})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := localaccount.NewAccounts(localaccount.Config{Users: users, Sessions: memstore.NewSessions()}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("库管会话却没给 IssueAccess, 得到 %v", err)
	}
	if a.Sessions == nil {
		t.Fatal("给了会话存储, 会话这一整块应在")
	}
	sessions := memstore.NewSessions()
	if _, err := localaccount.NewAccounts(localaccount.Config{Users: users, Sessions: sessions, Revoker: sessions, IssueAccess: issue}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("Sessions 与 Revoker 只给一个, 得到 %v", err)
	}
	// 库的会话存储同时满足「自己管会话的应用」要实现的吊销接口
	var _ localaccount.SessionRevoker = sessions
}

func TestNewAccounts_用内存实现配齐口令与发码(t *testing.T) {
	key, err := localaccount.DeriveKey(make([]byte, 32), "codes")
	if err != nil {
		t.Fatal(err)
	}
	counters := memstore.NewCounters()
	cfg := localaccount.Config{
		Users:         account.NewMemoryStore(),
		LoginCounters: counters, Codes: memstore.NewCodes(), Flows: memstore.NewFlows(),
		Keys:   localaccount.KeyRing{Codes: localaccount.KeySet{Current: key}},
		Policy: localaccount.Policy{RequireVerifiedEmail: true},
	}
	if _, err := localaccount.NewAccounts(cfg); err != nil {
		t.Fatal(err)
	}
}
