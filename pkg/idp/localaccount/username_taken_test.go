package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 按字节比较的存量表里有没规范化过的用户名 (大写的): 注册、管理员建号、改用户名时, 按提交的写法与规范写法各查一遍,
// 哪一种有人用都明说已被占用 —— 不建出一个只差大小写的账号 (之后照原来的写法登录, 会登到另一个人那里)。
func TestUsernameTaken_按两种写法各查一遍(t *testing.T) {
	ctx := context.Background()
	for _, stored := range []string{"Alice", "alice"} {
		t.Run("表里是 "+stored, func(t *testing.T) {
			h := newHarness(t, func(c *localaccount.Config) { c.Policy.Registration = localaccount.RegistrationOpen })
			owner := h.user(stored, "owner@example.com", strongPassword)
			err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "Alice", Email: "other@example.com"})
			wantCode(t, err, localaccount.CodeUsernameTaken)

			// 第一步用的是别的名字, 第二步换成被占的
			if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "someone", Email: "other@example.com"}); err != nil {
				t.Fatal(err)
			}
			h.wait()
			code := h.codeFor("other@example.com")
			complete := func(username string) error {
				_, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: username, Email: "other@example.com", Code: code, Password: strongPassword})
				return err
			}
			wantCode(t, complete("Alice"), localaccount.CodeUsernameTaken)

			_, err = h.a.Admin.CreateAccount(ctx, localaccount.AdminCreate{Username: "Alice", Email: "third@example.com"})
			wantCode(t, err, localaccount.CodeUsernameTaken)

			bob := h.user("bob", "bob@example.com", strongPassword)
			wantCode(t, h.a.Identifiers.ChangeUsername(ctx, h.proof(bob), "Alice"), localaccount.CodeUsernameTaken)

			if n := len(h.dir.allIdentifiers()); n != 4 {
				t.Errorf("标识一共 %d 条, 期望还是两个账号的 4 条", n)
			}
			// 码没用掉: 换个没人用的名字照样注册得成
			if err := complete("someone"); err != nil {
				t.Errorf("换个名字注册: %v", err)
			}
			if u := h.dir.user(owner); u.Username != stored {
				t.Errorf("原来的用户名被改成了 %q", u.Username)
			}
		})
	}
}

// 本人的旧用户名带大写: 改成规范写法是自己的名字, 照样改得动; 规范写法已属别人的, 改不动。
func TestChangeUsername_自己的旧写法不算被占(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	id := h.user("Alice", "", strongPassword)
	if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), "Alice"); err != nil {
		t.Errorf("把自己的 Alice 改成规范写法: %v", err)
	}
	other := newHarness(t)
	upper := other.user("Alice", "", strongPassword)
	lower := other.user("alice", "", strongPassword)
	wantCode(t, other.a.Identifiers.ChangeUsername(ctx, other.proof(upper), "Alice"), localaccount.CodeUsernameTaken)
	if got := other.dir.identifiers(lower); len(got) != 1 || got[0].Value != "alice" {
		t.Errorf("别人的标识变成 %v", got)
	}
}

// foldedNames 不分大小写的用户名列, 存着的可以是首字母大写的 (Alice)。
type foldedNames struct{ localaccount.IdentifierStore }

func (s foldedNames) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	if id.Kind != localaccount.IdentifierUsername || id.Value == "" {
		return s.IdentifierStore.FindByIdentifier(ctx, id)
	}
	lower := strings.ToLower(id.Value)
	id.Value = lower
	if owner, found, err := s.IdentifierStore.FindByIdentifier(ctx, id); found || err != nil {
		return owner, found, err
	}
	id.Value = strings.ToUpper(lower[:1]) + lower[1:]
	return s.IdentifierStore.FindByIdentifier(ctx, id)
}

// 表不分大小写时, 提交的写法与规范写法都找到本人自己: 不算被占, 照样改成规范写法。属于别人的照样拒绝。
func TestChangeUsername_两种写法都是自己的不算被占(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = foldedNames{c.Identifiers} })
	id, other := h.user("Alice", "", strongPassword), h.user("Bob", "", strongPassword)
	for _, form := range []string{"ALICE", "alice"} {
		owner, found, err := foldedNames{h.dir}.FindByIdentifier(ctx, localaccount.Identifier{Kind: localaccount.IdentifierUsername, Value: form})
		if err != nil || !found || owner.UserID != id {
			t.Fatalf("装置不对: 按 %s 找到 (%v, %v, %v)", form, owner, found, err)
		}
	}
	if err := h.a.Identifiers.ChangeUsername(ctx, h.proof(id), "ALICE"); err != nil {
		t.Errorf("改成自己名字的规范写法: %v", err)
	}
	wantCode(t, h.a.Identifiers.ChangeUsername(ctx, h.proof(other), "ALICE"), localaccount.CodeUsernameTaken)
}

// failingPasswords 读口令记录会失败的 PasswordStore。
type failingPasswords struct {
	localaccount.PasswordStore
	fail bool
}

func (p *failingPasswords) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	if p.fail {
		return localaccount.PasswordRecord{}, errStoreDown
	}
	return p.PasswordStore.LoadPassword(ctx, id)
}

// 带着设备凭据申请、完成找回时读口令记录失败 (核对凭据要它): 按存储故障处理, 不当成没有凭据。
func TestRecoveryDevice_读口令记录失败是存储故障(t *testing.T) {
	broken := &failingPasswords{}
	h := newHarness(t, withDevices, func(c *localaccount.Config) { broken.PasswordStore, c.Passwords = c.Passwords, broken })
	h.user("alice", aliceMail, strongPassword)
	held := h.device("alice", strongPassword)

	broken.fail = true
	h.wait()
	before := len(h.box.all())
	h.ev.reset()
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatalf("申请找回对外总是成功: %v", err)
	}
	h.wait()
	if !h.ev.has(audit.VerificationSendFailed) || len(h.box.all()) != before {
		t.Errorf("事件 %v, 多发了 %d 封; 期望不发码、留一条发送失败", h.ev.kinds(), len(h.box.all())-before)
	}

	broken.fail = false
	if err := h.startOn(held, aliceMail); err != nil {
		t.Fatal(err)
	}
	h.wait()
	code := h.codeFor(aliceMail)
	broken.fail = true
	_, err := h.recoverOn(held, aliceMail, code, freshPassword)
	wantCode(t, err, localaccount.CodeLookupUnavailable)
	broken.fail = false
	if step, err := h.recoverOn(held, aliceMail, code, freshPassword); err != nil || step == nil {
		t.Errorf("存储恢复之后同一个码: (%v, %v), 期望照样能用", step, err)
	}
}
