package localaccount_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 超长的口令不拿去算, 换一句固定的短句做等量的工作: 账号的口令恰好就是那一句时, 照样拒绝。
func TestSignIn_超长的口令不会对上代替它的短句(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "", localaccount.OverlongStandInForTest)
	long := strings.Repeat("x", 4*h.a.Policy().Password.MaxLength+1)
	_, err := h.signIn("alice", long)
	wantCode(t, err, localaccount.CodeInvalidCredentials)
	if _, err := h.signIn("alice", localaccount.OverlongStandInForTest); err != nil {
		t.Fatalf("对照: 那一句本身是这个账号的口令: %v", err)
	}
}

// 写新口令时存着的哈希换了: 只有「原来那份该升级、现在这份是升级之后的样子」才重写一次。原来那份本来就是当前的参数, 或者
// 「必须改口令」变了, 都说明有人换过口令, 不盖掉它 —— 即使修改时刻没有变。
func TestPassword_不像是登录升级的不重写(t *testing.T) {
	const old = "the old passphrase"
	for name, c := range map[string]struct {
		legacy     bool
		mustChange bool
	}{
		"原来那份不用升级": {legacy: false},
		"必须改口令变了":  {legacy: true, mustChange: true},
	} {
		mid := &midwaySaves{}
		h := newHarness(t, func(cfg *localaccount.Config) {
			mid.PasswordStore, cfg.Passwords = cfg.Passwords, mid
			cfg.Policy.Password.LegacyBcryptCost = bcrypt.MinCost
		})
		id := h.user("alice", "alice@example.com", old)
		if c.legacy {
			hash, _ := bcrypt.GenerateFromPassword([]byte(old), bcrypt.MinCost)
			h.dir.setPassword(id, localaccount.PasswordRecord{Hash: string(hash)})
		}
		other, err := localaccount.HashPasswordForTest(context.Background(), h.a, "set by the other side")
		if err != nil {
			t.Fatal(err)
		}
		mid.next(func() {
			rec := h.dir.password(id)
			rec.Hash, rec.MustChange = other, c.mustChange
			h.dir.setPassword(id, rec)
		})
		_, err = h.change(id, old, "the losing passphrase", "")
		if localaccount.CodeOf(err) != localaccount.CodeInvalidCredentials || h.dir.password(id).Hash != other {
			t.Errorf("%s: 盖掉了别人刚设的口令 (%v)", name, err)
		}
	}
}

// 没配口令的应用, 钩子交回「改口令」: 没有地方改, 是配置错误, 不把人放进做不完的待办里。
func TestSignIn_没配口令时钩子要求改口令(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Passwords, c.Policy.Registration = nil, localaccount.RegistrationClosed
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return []localaccount.RequiredAction{localaccount.ActionChangePassword}, nil
		}
	})
	u := h.dir.user(h.dir.add("alice", "alice@example.com", true, ""))
	_, err := localaccount.SignInWithoutPasswordForTest(context.Background(), h.a, &u)
	wantCode(t, err, localaccount.CodeMisconfigured)
}

// Problem* 常量都在 AllProblems 里: 应用按它穷举文案。
func TestProblems_常量都在清单里(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok && strings.HasPrefix(spec.Names[0].Name, "Problem") {
			names = append(names, spec.Names[0].Name)
		}
		return true
	})
	if got := localaccount.AllProblems(); len(names) < 7 || len(got) != len(names) || !slices.Contains(got, localaccount.ProblemSameAsCurrent) {
		t.Errorf("常量 %v, 清单 %v", names, got)
	}
}
