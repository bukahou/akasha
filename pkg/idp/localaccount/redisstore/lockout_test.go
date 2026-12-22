package redisstore_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// aliceOnly 只有一个账号的用户表与它的口令。
type aliceOnly struct{ rec localaccount.PasswordRecord }

func (*aliceOnly) GetLocalUser(_ context.Context, id account.UserID) (*account.User, error) {
	if id != "alice-id" {
		return nil, nil
	}
	return &account.User{ID: id, Enabled: true}, nil
}

func (*aliceOnly) ListIdentifiers(_ context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	if id != "alice-id" {
		return nil, nil
	}
	return []localaccount.IdentifierInfo{{Kind: localaccount.IdentifierEmail, Value: "alice@example.com", Verified: true}}, nil
}

func (*aliceOnly) FindByIdentifier(_ context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	return localaccount.IdentifierOwner{UserID: "alice-id", Verified: true}, id.Value == "alice@example.com", nil
}

func (*aliceOnly) SaveIdentifier(context.Context, account.UserID, localaccount.IdentifierInfo) error {
	return errors.New("这里不改标识")
}

func (a *aliceOnly) LoadPassword(_ context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	if id != "alice-id" {
		return localaccount.PasswordRecord{}, nil
	}
	return a.rec, nil
}

func (a *aliceOnly) SavePassword(_ context.Context, _ account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	if a.rec.Hash != oldHash {
		return false, nil
	}
	a.rec = rec
	return true, nil
}

func (*aliceOnly) UpgradePasswordHash(context.Context, account.UserID, string, string) (bool, error) {
	return false, errors.New("这里没有要升级的哈希")
}
func (a *aliceOnly) RemovePassword(context.Context, account.UserID) error {
	a.rec = localaccount.PasswordRecord{}
	return nil
}

// lastMail 最后一封找回信。几封信会同时投递, 写时加锁; 读之前要先 WaitDeliveries。
type lastMail struct {
	mu sync.Mutex
	m  messages.Message
}

func (l *lastMail) SendMessage(_ context.Context, m messages.Message) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m.Purpose == messages.PurposeRecoverPassword {
		l.m = m
	}
	return nil
}

// 设备自己的计数键、记在设备名下的码、各自独立的链接, 在 Redis 上都成立 (键与主体以 NUL 开头)。
func TestLockout_登录过的设备与链接(t *testing.T) {
	ctx := t.Context()
	clock := localaccounttest.NewClock()
	s := fresh(t, client(t), clock)
	users, box := &aliceOnly{}, &lastMail{}
	key := localaccount.KeySet{Current: make([]byte, 32)}
	a, err := localaccount.NewAccounts(localaccount.Config{
		Users: users, Identifiers: users, Passwords: users, LoginCounters: s, Codes: s, Messages: box,
		Keys: localaccount.KeyRing{Codes: key, Devices: key},
		Policy: localaccount.Policy{
			Identifiers: []localaccount.IdentifierKind{localaccount.IdentifierEmail},
			Password:    localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1},
		},
		RecoveryLink: func(token localaccount.RecoveryLinkToken) string {
			return "https://app.example.com/r?t=" + string(token)
		},
		Clock: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: "alice-id", Reason: localaccount.SetupInvite, Delivery: localaccount.SetupReturn})
	if err != nil {
		t.Fatal(err)
	}
	step, err := a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice@example.com", Code: setup.Code, Password: "the first passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(held localaccount.DeviceCredentials, password string) (*localaccount.Step, error) {
		return a.SignIn.WithPassword(ctx, localaccount.PasswordSignIn{Identifier: "alice@example.com", Password: password, Device: held})
	}
	for range 11 {
		_, _ = signIn("", "wrong passphrase")
	}
	if _, err := signIn("", "the first passphrase"); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("对照: 新设备应被限: %v", err)
	}
	if step, err = signIn(step.Device, "the first passphrase"); err != nil {
		t.Fatalf("登录过的设备: %v", err)
	}
	start := func(held localaccount.DeviceCredentials) messages.Message {
		t.Helper()
		if err := a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com", Device: held}); err != nil {
			t.Fatal(err)
		}
		if err := a.WaitDeliveries(ctx); err != nil {
			t.Fatal(err)
		}
		return box.m
	}
	mine := start(step.Device)
	start("")
	step, err = a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: "alice@example.com", Code: mine.Code, NewPassword: "the second passphrase", Device: step.Device})
	if err != nil {
		t.Fatalf("设备上的那张: %v", err)
	}
	first := start(step.Device)
	clock.Advance(2 * time.Minute)
	start("")
	_, token, _ := strings.Cut(first.Link, "t=")
	byLink := localaccount.RecoveryCompletion{Link: localaccount.RecoveryLinkToken(token), NewPassword: "the third passphrase"}
	if _, err := a.Recovery.Complete(ctx, byLink); err != nil {
		t.Fatalf("先发的链接: %v", err)
	}
	if _, err := a.Recovery.Complete(ctx, byLink); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Errorf("用过的链接: %v", err)
	}

	// 每次重新登录都是一份新凭据, 按账号合计每天 20 封: 前面在设备上申请过 2 次
	again := func() error {
		step, err := signIn("", "the third passphrase")
		if err != nil {
			t.Fatal(err)
		}
		return a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "alice@example.com", Device: step.Device})
	}
	for i := range 18 {
		if err := again(); err != nil {
			t.Fatalf("登录过的设备第 %d 次: %v", i+3, err)
		}
	}
	if err := again(); !errors.Is(err, localaccount.CodeThrottled) {
		t.Errorf("登录过的设备合计第 21 次应被限: %v", err)
	}
	clock.Advance(24 * time.Hour)
	if err := again(); err != nil {
		t.Errorf("一天之后: %v", err)
	}
	if err := a.WaitDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
}
