package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 请求中途断了 (用户关页面、连点两下): 口令已经写进去时, 会话要照样踢掉、纪元照样推进。用户没收到回答, 再试一次旧口令已经
// 不对, 不会有第二次机会。

// requestCut 照 database/sql 的样子认 ctx 的一组存储: 走到 at 这一步时请求断掉。
type requestCut struct {
	at     string
	cancel context.CancelFunc
	// unbounded 请求断掉之后还有哪一步的 ctx 没有期限 (存储卡住时会一直等下去)
	unbounded []string
}

func (c *requestCut) step(ctx context.Context, name string) error {
	if c.cancel != nil && c.at == name {
		c.cancel()
	}
	if _, ok := ctx.Deadline(); c.cancel != nil && !ok {
		c.unbounded = append(c.unbounded, name)
	}
	return ctx.Err()
}

type cutPasswords struct {
	localaccount.PasswordStore
	*requestCut
}

func (s cutPasswords) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	if err := s.step(ctx, "写口令"); err != nil {
		return false, err
	}
	ok, err := s.PasswordStore.SavePassword(ctx, id, oldHash, rec)
	_ = s.step(ctx, "写完口令")
	return ok, err
}

func (s cutPasswords) RemovePassword(ctx context.Context, id account.UserID) error {
	if err := s.step(ctx, "写口令"); err != nil {
		return err
	}
	err := s.PasswordStore.RemovePassword(ctx, id)
	_ = s.step(ctx, "写完口令")
	return err
}

type cutIdentifiers struct {
	localaccount.IdentifierStore
	*requestCut
}

func (s cutIdentifiers) SaveIdentifier(ctx context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	if err := s.step(ctx, "写地址"); err != nil {
		return err
	}
	err := s.IdentifierStore.SaveIdentifier(ctx, id, info)
	_ = s.step(ctx, "写完地址")
	return err
}

type cutCreator struct {
	localaccount.LocalUserCreator
	*requestCut
}

func (s cutCreator) CreateLocalUser(ctx context.Context, u localaccount.NewLocalUser) (account.UserID, error) {
	if err := s.step(ctx, "建号"); err != nil {
		return "", err
	}
	id, err := s.LocalUserCreator.CreateLocalUser(ctx, u)
	_ = s.step(ctx, "建完号")
	return id, err
}

type cutSessions struct {
	localaccount.SessionStore
	*requestCut
}

func (s cutSessions) RevokeUserSessions(ctx context.Context, id account.UserID) (int, error) {
	if err := s.step(ctx, "踢会话"); err != nil {
		return 0, err
	}
	return s.SessionStore.RevokeUserSessions(ctx, id)
}

func (s cutSessions) RevokeOtherSessions(ctx context.Context, id account.UserID, keep string) (int, error) {
	if err := s.step(ctx, "踢会话"); err != nil {
		return 0, err
	}
	return s.SessionStore.RevokeOtherSessions(ctx, id, keep)
}

type cutEpochs struct {
	localaccount.EpochStore
	*requestCut
}

func (s cutEpochs) AdvanceEpoch(ctx context.Context, key string, at time.Time) error {
	if err := s.step(ctx, "推纪元"); err != nil {
		return err
	}
	return s.EpochStore.AdvanceEpoch(ctx, key, at)
}

func cutHarness(t *testing.T) (*harness, *requestCut) {
	t.Helper()
	cut := &requestCut{}
	h, _ := newSessionHarness(t, func(c *localaccount.Config) {
		c.Passwords, c.Identifiers = cutPasswords{c.Passwords, cut}, cutIdentifiers{c.Identifiers, cut}
		c.Creator, c.Sessions, c.Epochs = cutCreator{c.Creator, cut}, cutSessions{c.Sessions, cut}, cutEpochs{c.Epochs, cut}
	})
	return h, cut
}

// during 跑 f, 走到 at 这一步时请求断掉。
func (c *requestCut) during(at string, f func(ctx context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.at, c.cancel = at, cancel
	f(ctx)
	c.cancel = nil
}

func TestInterrupted_写到一半请求断了照样踢会话(t *testing.T) {
	const mail, fresh = "alice@example.com", "the owner's new passphrase"
	password := []string{"写口令", "写完口令", "踢会话", "推纪元"}
	for name, tc := range map[string]struct {
		at []string
		// prepare 走到只差最后一步, 返回那一步
		prepare func(h *harness, id account.UserID) func(ctx context.Context)
	}{
		"改口令": {password, func(h *harness, id account.UserID) func(context.Context) {
			return func(ctx context.Context) {
				_, _ = h.a.Password.Change(ctx, localaccount.PasswordChange{UserID: id, Current: strongPassword, New: fresh})
			}
		}},
		"登录后必须改口令": {password, func(h *harness, id account.UserID) func(context.Context) {
			h.dir.setMustChange(id)
			step, err := h.signIn("alice", strongPassword)
			flow := mustPend(h.t, step, err, localaccount.ActionChangePassword)
			return func(ctx context.Context) { _, _ = h.a.SignIn.ResolveAction(ctx, flow, localaccount.NewPassword(fresh)) }
		}},
		"找回": {password, func(h *harness, id account.UserID) func(context.Context) {
			code := h.startRecovery(mail)
			return func(ctx context.Context) {
				_, _ = h.a.Recovery.Complete(ctx, localaccount.RecoveryCompletion{Address: mail, Code: code, NewPassword: fresh})
			}
		}},
		"凭设定码": {password, func(h *harness, id account.UserID) func(context.Context) {
			setup, err := h.a.Admin.IssueSetupCode(context.Background(), localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn})
			if err != nil {
				h.t.Fatal(err)
			}
			return func(ctx context.Context) {
				_, _ = h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: setup.Identifier, Code: setup.Code, Password: fresh})
			}
		}},
		"管理员立即去掉口令": {password, func(h *harness, id account.UserID) func(context.Context) {
			return func(ctx context.Context) {
				_, _ = h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn, RevokeNow: true})
			}
		}},
		"改邮箱": {[]string{"写地址", "写完地址", "踢会话", "推纪元"}, func(h *harness, id account.UserID) func(context.Context) {
			if err := h.a.Identifiers.StartEmailChange(context.Background(), h.proof(id), "new@example.org"); err != nil {
				h.t.Fatal(err)
			}
			code := h.codeFor("new@example.org")
			return func(ctx context.Context) {
				_, _ = h.a.Identifiers.ConfirmEmailChange(ctx, localaccount.EmailChangeConfirm{UserID: id, Code: code})
			}
		}},
		"重放旧的 refresh": {[]string{"踢会话", "推纪元"}, func(h *harness, id account.UserID) func(context.Context) {
			used := h.start(id).RefreshToken
			if _, err := h.refresh(used); err != nil {
				h.t.Fatal(err)
			}
			return func(ctx context.Context) {
				_, _ = h.a.Sessions.Refresh(ctx, localaccount.SessionRefresh{RefreshToken: used})
			}
		}},
	} {
		for _, at := range tc.at {
			t.Run(name+"/"+at, func(t *testing.T) {
				h, cut := cutHarness(t)
				id := h.user("alice", mail, strongPassword)
				last := tc.prepare(h, id)
				stolen := h.start(id)
				cut.during(at, last)
				h.wait()
				if len(cut.unbounded) > 0 {
					t.Errorf("这几步的 ctx 没有期限: %v", cut.unbounded)
				}
				if list, err := h.a.Sessions.List(context.Background(), id); err != nil || len(list) != 0 {
					t.Errorf("还有 %d 条会话 (%v)", len(list), err)
				}
				if !localaccount.NewRevocationChecker(h.epochs).IsRevoked(context.Background(), id, stolen.IssuedAt) {
					t.Error("之前签出的 access 令牌还认得")
				}
			})
		}
	}
}

// 注册时账号已建好、请求断了: 口令照样写进去, 不留下一个没有口令、又占着用户名与邮箱的账号 (它不能自助找回)。
func TestInterrupted_注册到一半请求断了账号照样有口令(t *testing.T) {
	const mail = "carol@example.com"
	for _, at := range []string{"建号", "建完号", "写口令"} {
		t.Run(at, func(t *testing.T) {
			h, cut := cutHarness(t)
			if err := h.a.Registration.Start(context.Background(), localaccount.RegistrationStart{Username: "carol", Email: mail}); err != nil {
				t.Fatal(err)
			}
			code := h.codeFor(mail)
			cut.during(at, func(ctx context.Context) {
				_, _ = h.a.Registration.Complete(ctx, localaccount.Registration{Username: "carol", Email: mail, Code: code, Password: strongPassword})
			})
			if step, err := h.signIn("carol", strongPassword); err != nil || step.State != localaccount.StepDone {
				t.Fatalf("注册完登录不了: %+v (%v)", step, err)
			}
		})
	}
}
