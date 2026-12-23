package localaccountsql_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// onlyAlice 只有一个账号的用户表 (按字节比较); 删掉之后就没有了。
type onlyAlice struct{ gone bool }

func (o *onlyAlice) GetLocalUser(_ context.Context, id account.UserID) (*account.User, error) {
	if o.gone || id != "alice-id" {
		return nil, nil
	}
	return &account.User{ID: id, Username: "alice", Email: "alice@example.com", EmailVerified: true, Enabled: true}, nil
}

func (o *onlyAlice) ListIdentifiers(_ context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	if o.gone || id != "alice-id" {
		return nil, nil
	}
	return []localaccount.IdentifierInfo{{Kind: localaccount.IdentifierUsername, Value: "alice", Verified: true}, {Kind: localaccount.IdentifierEmail, Value: "alice@example.com", Verified: true}}, nil
}

func (o *onlyAlice) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	ids, _ := o.ListIdentifiers(ctx, "alice-id")
	for _, info := range ids {
		if info.Kind == id.Kind && info.Value == id.Value {
			return localaccount.IdentifierOwner{UserID: "alice-id", Verified: true}, true, nil
		}
	}
	return localaccount.IdentifierOwner{}, false, nil
}

func (o *onlyAlice) SaveIdentifier(context.Context, account.UserID, localaccount.IdentifierInfo) error {
	return errors.New("这里不改标识")
}
func (o *onlyAlice) MarkDeleting(context.Context, account.UserID) error { return nil }
func (o *onlyAlice) DeleteUser(context.Context, account.UserID) error   { o.gone = true; return nil }

// mailbox 记下每一封信。
type mailbox struct {
	mu   sync.Mutex
	sent []messages.Message
}

func (m *mailbox) SendMessage(_ context.Context, msg messages.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mailbox) recoveries() (out []messages.Message) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, msg := range m.sent {
		if msg.Purpose == messages.PurposeRecoverPassword {
			out = append(out, msg)
		}
	}
	return out
}

// 设备自己的键、记在设备名下的码、各自独立的链接, 在各种库上都成立 (键与主体以 NUL 开头; 有的库按排序规则比较)。
func TestLockout_各种库上(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			ctx := t.Context()
			db := b.open(t)
			now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
			s, err := sqlstore.NewStore(db, b.d, sqlstore.WithClock(func() time.Time { return now }))
			if err != nil {
				t.Fatal(err)
			}
			users, box := &onlyAlice{}, &mailbox{}
			a, err := localaccount.NewAccounts(localaccount.Config{
				Users: users, Identifiers: users, Eraser: users, Passwords: s, LoginCounters: s, Codes: s, Messages: box,
				Keys: localaccount.KeyRing{
					Codes: localaccount.KeySet{Current: make([]byte, 32)}, Devices: localaccount.KeySet{Current: make([]byte, 32)},
				},
				Policy: localaccount.Policy{
					Identifiers: []localaccount.IdentifierKind{localaccount.IdentifierUsername, localaccount.IdentifierEmail},
					Password:    localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1},
				},
				RecoveryLink: func(token localaccount.RecoveryLinkToken) string {
					return "https://app.example.com/r?t=" + string(token)
				},
				Clock: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			password := "the first passphrase, long enough"
			setup, err := a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: "alice-id", Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
			if err != nil {
				t.Fatal(err)
			}
			step, err := a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice", Code: setup.Code, Password: password})
			if err != nil {
				t.Fatal(err)
			}
			held := step.Device
			signIn := func(d localaccount.DeviceCredentials, pw string) error {
				step, err := a.SignIn.WithPassword(ctx, localaccount.PasswordSignIn{Identifier: "alice", Password: pw, Device: d})
				if err == nil {
					held = step.Device
				}
				return err
			}
			for range 11 {
				_ = signIn("", "wrong passphrase")
			}
			if err := signIn("", password); !errors.Is(err, localaccount.CodeThrottled) {
				t.Fatalf("对照: 新设备应被限: %v", err)
			}
			for range 2 {
				if err := signIn(held, password); err != nil {
					t.Fatalf("登录过的设备: %v", err)
				}
			}
			start := func(d localaccount.DeviceCredentials) messages.Message {
				t.Helper()
				if err := a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com", Device: d}); err != nil {
					t.Fatal(err)
				}
				if err := a.WaitDeliveries(ctx); err != nil {
					t.Fatal(err)
				}
				now = now.Add(2 * time.Minute)
				sent := box.recoveries()
				return sent[len(sent)-1]
			}
			mine := start(held)
			theirs := start("")
			complete := func(req localaccount.RecoveryCompletion) error {
				step, err := a.Recovery.Complete(ctx, req)
				if err == nil {
					held = step.Device
				}
				return err
			}
			if err := complete(localaccount.RecoveryCompletion{Address: "alice@example.com", Code: mine.Code, NewPassword: "the second passphrase", Device: held}); err != nil {
				t.Fatalf("后来别人申请过一次, 设备上的那张应还能用: %v", err)
			}
			first, second := start(held), start("")
			_, token, _ := strings.Cut(first.Link, "t=")
			if err := complete(localaccount.RecoveryCompletion{Link: localaccount.RecoveryLinkToken(token), NewPassword: "the third passphrase"}); err != nil {
				t.Fatalf("先发的链接应还能用: %v", err)
			}
			for _, m := range []messages.Message{theirs, first, second} {
				_, token, _ := strings.Cut(m.Link, "t=")
				if err := complete(localaccount.RecoveryCompletion{Link: localaccount.RecoveryLinkToken(token), NewPassword: "the fourth passphrase"}); !errors.Is(err, localaccount.CodeInvalidCode) {
					t.Errorf("口令换过之后, 之前的链接都该作废: %v", err)
				}
			}
			// 每次重新登录都是一份新凭据, 按账号合计每天 20 封: 前面在设备上申请过 2 次
			again := func() error {
				if err := signIn("", "the third passphrase"); err != nil {
					t.Fatal(err)
				}
				return a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com", Device: held})
			}
			for i := range 18 {
				if err := again(); err != nil {
					t.Fatalf("登录过的设备第 %d 次: %v", i+3, err)
				}
			}
			if err := again(); !errors.Is(err, localaccount.CodeThrottled) {
				t.Errorf("登录过的设备合计第 21 次应被限: %v", err)
			}
			now = now.Add(24 * time.Hour)
			start(held)
			if _, err := a.Admin.DeleteAccount(ctx, "alice-id", localaccount.DeleteHooks{}); err != nil {
				t.Fatal(err)
			}
			if n := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_codes WHERE payload LIKE '%@%' OR subject LIKE '%@%'"); n != 0 {
				t.Errorf("注销之后还有 %d 行带着地址", n)
			}
			now = now.Add(72 * time.Hour)
			if _, err := a.PurgeExpired(ctx); err != nil {
				t.Fatal(err)
			}
			if n := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_codes"); n != 0 {
				t.Errorf("过期之后清理不掉: 还有 %d 行", n)
			}
			if n := dbtest.CountRows(t, db, "SELECT COUNT(*) FROM idp_local_counters"); n != 0 {
				t.Errorf("计数过了保留期清理不掉: 还有 %d 行", n)
			}
		})
	}
}
