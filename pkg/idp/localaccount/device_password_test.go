package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 改过口令之后, 之前签的设备凭据一律不认: 登录成功不限次, 知道旧口令的人可以先囤一批, 每份各有自己的次数。

// guesses 对方拿着手里的凭据, 几乎同时能猜几次新口令、寄出几封找回信、猜几次 6 位码。
func (h *harness) guesses(held []localaccount.DeviceCredentials) (passwords, mails, codes int) {
	h.t.Helper()
	for _, d := range held {
		for {
			if _, err := h.signInOn(d, "alice", "a guess at the new one"); localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials {
				break
			}
			passwords++
		}
		if h.startOn(d, aliceMail) == nil {
			mails++
			h.wait()
		}
		for range h.a.Policy().Codes.MaxAttempts {
			if _, err := h.recoverOn(d, aliceMail, "000000", strongPassword); localaccount.CodeOf(err) == localaccount.CodeInvalidCode {
				codes++
			}
		}
	}
	return passwords, mails, codes
}

func TestDevice_改口令之前囤的都不认(t *testing.T) {
	run := func(devices bool) (int, int, int) {
		h := newHarness(t, func(c *localaccount.Config) {
			if devices {
				withDevices(c)
			}
		})
		id := h.user("alice", aliceMail, strongPassword)
		var held []localaccount.DeviceCredentials
		for range 50 {
			step, err := h.signIn("alice", strongPassword)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, step.Device)
		}
		h.clk.advance(2 * time.Second)
		if _, err := h.change(id, strongPassword, "changed by the owner", ""); err != nil {
			t.Fatal(err)
		}
		h.wait()
		return h.guesses(held)
	}
	p, m, c := run(true)
	wantP, wantM, wantC := run(false)
	if p != wantP || m != wantM || c != wantC || p != 10 || m != 1 {
		t.Errorf("囤了 50 份: 猜口令 %d 次、寄信 %d 封、猜码 %d 次; 没有凭据时 %d、%d、%d", p, m, c, wantP, wantM, wantC)
	}
}

// roundedPasswords 应用的表把修改时刻存成别的精度 (往早里截的、四舍五入进位的)。
type roundedPasswords struct {
	localaccount.PasswordStore
	round func(time.Time) time.Time
}

func (r roundedPasswords) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	rec.ChangedAt = r.round(rec.ChangedAt)
	return r.PasswordStore.SavePassword(ctx, id, oldHash, rec)
}

// 设口令走完时给出的那一份 (与设口令在同一秒里) 要认, 不论应用的表把时刻存成什么精度; 之前的那一份不认。
func TestDevice_设口令时给出的那一份要认(t *testing.T) {
	ctx := context.Background()
	ways := map[string]func(h *harness, id account.UserID, held localaccount.DeviceCredentials) (*localaccount.Step, error){
		"找回": func(h *harness, _ account.UserID, held localaccount.DeviceCredentials) (*localaccount.Step, error) {
			return h.recoverOn(held, aliceMail, h.startRecovery(aliceMail), freshPassword)
		},
		"凭设定码": func(h *harness, id account.UserID, held localaccount.DeviceCredentials) (*localaccount.Step, error) {
			out, err := h.a.Admin.IssueSetupCode(ctx, setupRequest(string(id), localaccount.SetupReset, localaccount.SetupReturn))
			if err != nil {
				return nil, err
			}
			return h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "alice", Code: out.Code, Password: freshPassword, Device: held})
		},
		"必须改口令": func(h *harness, id account.UserID, held localaccount.DeviceCredentials) (*localaccount.Step, error) {
			h.dir.setMustChange(id)
			step, err := h.signInOn(held, "alice", strongPassword)
			if err != nil {
				return nil, err
			}
			return h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword(freshPassword).WithDevice(held))
		},
	}
	for precision, round := range map[string]func(time.Time) time.Time{
		"原样":   func(t time.Time) time.Time { return t },
		"往早里截": func(t time.Time) time.Time { return t.Truncate(time.Second) },
		"进位":   func(t time.Time) time.Time { return t.Add(time.Second - 1).Truncate(time.Second) },
	} {
		for way, run := range ways {
			h := newHarness(t, withDevices, func(c *localaccount.Config) { c.Passwords = roundedPasswords{c.Passwords, round} })
			id := h.user("alice", aliceMail, strongPassword)
			before := h.device("alice", strongPassword)
			h.clk.advance(5*time.Second + 600*time.Millisecond)
			step, err := run(h, id, before)
			if err != nil {
				t.Fatalf("%s, %s: %v", precision, way, err)
			}
			h.clk.advance(2 * time.Hour)
			h.from(attacker, func() {
				for range 20 {
					_, _ = h.signIn("alice", "wrong passphrase")
				}
			})
			if _, err := h.signInOn(step.Device, "alice", freshPassword); err != nil {
				t.Errorf("%s, %s: 刚给出的那一份不认: %v", precision, way, err)
			}
			if _, err := h.signInOn(before, "alice", freshPassword); !errors.Is(err, localaccount.CodeThrottled) {
				t.Errorf("%s, %s: 之前的那一份还认: %v", precision, way, err)
			}
		}
	}
}

// 登录时就地升级哈希不是换口令: 别的设备上的凭据照样认。
func TestDevice_升级哈希不影响凭据(t *testing.T) {
	h := newHarness(t, withDevices, func(c *localaccount.Config) { c.Policy.Password.LegacyBcryptCost = bcrypt.MinCost })
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	id := h.user("alice", "", strongPassword)
	h.dir.setPassword(id, localaccount.PasswordRecord{Hash: h.dir.password(id).Hash, ChangedAt: h.clk.now()})
	h.clk.advance(time.Hour)
	held := h.device("alice", strongPassword)
	h.dir.setPassword(id, localaccount.PasswordRecord{Hash: string(legacy), ChangedAt: h.dir.password(id).ChangedAt})
	h.clk.advance(time.Hour)
	if _, err := h.signIn("alice", strongPassword); err != nil || !h.ev.has(audit.PasswordRehashed) {
		t.Fatalf("对照: 登录应升级哈希: %v", err)
	}
	h.lockAccount("alice")
	step, err := h.signInOn(held, "alice", strongPassword)
	mustDone(t, step, err, id)
}
