package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 存量 bcrypt 账号换口令的那一刻, 另一处恰好登录、把哈希升级了: 口令没有换过, 库自己按升级之后的那一份再写, 本人不用重来。
// 那一刻口令真的被换掉了的, 照旧不盖掉。
func TestPassword_换口令时哈希刚被登录升级(t *testing.T) {
	const old, fresh = "old legacy passphrase", "the owner's new passphrase"
	ways := map[string]func(h *harness, id account.UserID) func() error{
		"改口令": func(h *harness, id account.UserID) func() error {
			return func() error { _, err := h.change(id, old, fresh, ""); return err }
		},
		"找回": func(h *harness, _ account.UserID) func() error {
			code := h.startRecovery("alice@example.com")
			return func() error { _, err := h.recover("alice@example.com", code, fresh); return err }
		},
		"凭设定码": func(h *harness, id account.UserID) func() error {
			out, err := h.a.Admin.IssueSetupCode(context.Background(), setupRequest(string(id), localaccount.SetupReset, localaccount.SetupReturn))
			if err != nil {
				h.t.Fatal(err)
			}
			return func() error { _, err := h.acceptSetup(out, fresh); return err }
		},
	}
	for name, prepare := range ways {
		for _, changed := range []bool{false, true} {
			mid := &midwaySaves{}
			h := newHarness(t, func(c *localaccount.Config) {
				mid.PasswordStore, c.Passwords = c.Passwords, mid
				c.Policy.Password.LegacyBcryptCost = bcrypt.MinCost
			})
			legacy, _ := bcrypt.GenerateFromPassword([]byte(old), bcrypt.MinCost)
			id := h.dir.add("alice", "alice@example.com", true, string(legacy))
			run := prepare(h, id)
			h.wait()
			mid.next(func() {
				if step, err := h.signIn("alice", old); err != nil || step.Done == nil || strings.HasPrefix(h.dir.password(id).Hash, "$2") {
					t.Errorf("对照: 登录应成功并升级哈希: %v", err)
				}
				if changed {
					if _, err := h.change(id, old, "changed by the other side", ""); err != nil {
						t.Error(err)
					}
				}
			})
			err := run()
			want := fresh
			if changed {
				want = "changed by the other side"
			}
			if (err != nil) != changed {
				t.Errorf("%s, 另一处换过口令 = %v: %v", name, changed, err)
			}
			if _, err := h.signIn("alice", want); err != nil {
				t.Errorf("%s, 另一处换过口令 = %v: 之后应以 %q 登录: %v", name, changed, want, err)
			}
		}
	}
}

// 同一秒里吊销两次: 夹在中间签出的 access 令牌也失效 (第一次把纪元推到下一秒起点, 之后签的就定在那一刻)。
func TestRevocation_同一秒吊销两次(t *testing.T) {
	ctx := context.Background()
	for name, revoke := range map[string]func(h *harness, id account.UserID) error{
		"踢掉一个人": func(h *harness, id account.UserID) error {
			_, err := h.a.Admin.RevokeSessions(ctx, id, "test")
			return err
		},
		"登出所有人": func(h *harness, _ account.UserID) error { _, err := h.a.Admin.RevokeEveryone(ctx, "test"); return err },
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newSessionHarness(t)
			id := h.user("alice", "alice@example.com", strongPassword)
			checker := localaccount.NewRevocationChecker(h.epochs)
			var last *localaccount.SessionTokens
			for i := range 4 {
				if err := revoke(h, id); err != nil {
					t.Fatal(err)
				}
				if last != nil && !checker.IsRevoked(ctx, id, last.IssuedAt) {
					t.Fatalf("第 %d 次吊销之前签的令牌还认得", i+1)
				}
				if last != nil {
					if _, err := h.refresh(last.RefreshToken); err == nil {
						t.Fatalf("第 %d 次吊销之前的会话还能续期", i+1)
					}
				}
				h.clk.advance(100 * time.Millisecond)
				last = h.start(id)
				if checker.IsRevoked(ctx, id, last.IssuedAt) {
					t.Fatalf("第 %d 次吊销之后重新登录, 令牌当场失效", i+1)
				}
				h.clk.advance(100 * time.Millisecond)
			}
			if _, err := h.refresh(last.RefreshToken); err != nil {
				t.Errorf("最后一次吊销之后登录的会话续不了期: %v", err)
			}
		})
	}
}

// 同一秒里改两次口令: 给留下的设备重签的令牌 (按 ReissueAt) 有效, 之前签的都失效。
func TestPassword_同一秒改两次时重签的时刻(t *testing.T) {
	ctx := context.Background()
	h, _ := newSessionHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	keep := h.start(id)
	checker := localaccount.NewRevocationChecker(h.epochs)
	first, err := h.change(id, strongPassword, "the second passphrase", keep.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.change(id, "the second passphrase", "the third passphrase", keep.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if checker.IsRevoked(ctx, id, second.ReissueAt) {
		t.Error("按 ReissueAt 重签的令牌当场失效")
	}
	if !checker.IsRevoked(ctx, id, first.ReissueAt) {
		t.Error("第一次改口令之后重签的令牌, 第二次改完还认得")
	}
}

// hookedCreate 建会话之后、交回之前跑一次 then。
type hookedCreate struct {
	localaccount.SessionStore
	then func()
}

func (s *hookedCreate) CreateSession(ctx context.Context, rec localaccount.SessionRecord, refresh localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	out, err := s.SessionStore.CreateSession(ctx, rec, refresh)
	runOnce(&s.then)
	return out, err
}

// 建会话时账号恰好被停用 (应用改了状态, 踢会话要等这条建好才踢得到): 建完再看一次, 不可用就删掉、不签令牌。
func TestSessions_建会话时账号恰好被停用(t *testing.T) {
	hook := &hookedCreate{}
	h, iss := newSessionHarness(t, func(c *localaccount.Config) { hook.SessionStore, c.Sessions = c.Sessions, hook })
	id := h.user("alice", "alice@example.com", strongPassword)
	proof := h.proof(id)
	hook.then = func() { h.dir.setEnabled(id, false) }
	_, err := h.a.Sessions.Start(context.Background(), localaccount.SessionStart{Auth: proof})
	wantCode(t, err, localaccount.CodeAccountDisabled)
	if n := iss.count(); n != 0 {
		t.Errorf("签出了 %d 张 access 令牌", n)
	}
	if list, err := h.a.Sessions.List(context.Background(), id); err != nil || len(list) != 0 {
		t.Errorf("会话还在: %v, %v", list, err)
	}
}

// 启动时建号做到一半启动的 ctx 断了 (部署超时、收到停止信号): 口令照样写进去, 不留下一个没有口令的管理员。
func TestInterrupted_启动时建号到一半断了照样有口令(t *testing.T) {
	for _, at := range []string{"建号", "建完号", "写口令"} {
		h, cut := cutHarness(t)
		cut.during(at, func(ctx context.Context) {
			_, _ = h.a.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{Username: "admin", Password: strongPassword, SkipMustChange: true})
		})
		if step, err := h.signIn("admin", strongPassword); err != nil || step.State != localaccount.StepDone {
			t.Errorf("断在「%s」: 建完登录不了: %+v (%v)", at, step, err)
		}
		if len(cut.unbounded) != 0 {
			t.Errorf("断在「%s」: 这几步的 ctx 没有期限: %v", at, cut.unbounded)
		}
	}
}

// 登录时交来超长的口令: 不去校验 (哈希的开销随长度涨), 与口令不对同一个回答、照样计次、做的哈希工作一样多。
func TestSignIn_超长的口令(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	limit := 4 * h.a.Policy().Password.MaxLength // 设口令时同一个上限: 规范化之前按字节数挡
	long, longest := strings.Repeat("x", limit+1), strings.Repeat("y", limit)
	id := h.user("alice", "", long)
	h.user("bob", "", longest)
	if step, err := h.signIn("bob", longest); err != nil || step.Done == nil {
		t.Fatalf("对照: 刚好到上限的照常校验: %v", err)
	}
	work := func(password string) uint64 {
		before, _ := localaccount.HashWorkForTest(h.a)
		_, err := h.signIn("alice", password)
		wantCode(t, err, localaccount.CodeInvalidCredentials)
		after, _ := localaccount.HashWorkForTest(h.a)
		return after - before
	}
	if a, b := work(long), work("not the password"); a != b || a == 0 {
		t.Errorf("超长的口令做的工作 %d, 口令不对的 %d", a, b)
	}
	if st, err := h.counters.PeekCounter(ctx, localaccount.CounterLoginAccount, "alice"); err != nil || st.Count != 2 {
		t.Errorf("应计两次失败: %+v, %v", st, err)
	}
	if _, err := h.change(id, long, "the new passphrase", ""); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Errorf("改口令时的旧口令同样: %v", err)
	}
}
