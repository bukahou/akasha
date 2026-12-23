package localaccount_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
)

// addSocial 在同一张表里建一个经第三方登录建的账号 (没有口令; 邮箱是上游说的)。
func (d *directory) addSocial(username, email string, verified bool) account.UserID {
	id := d.add(username, email, verified, "")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rows[id].social = true
	return id
}

// 测试替身本身守「只交本地账号」的契约 (下面的门面测试靠它)。
func TestDirectory_只交本地账号(t *testing.T) {
	localaccounttest.RunLocalView(t, func(*testing.T) localaccounttest.LocalViewFixture {
		d := newDirectory()
		return localaccounttest.LocalViewFixture{
			Users: d, Identifiers: d,
			SeedLocal: func(_ context.Context, username, email string, verified bool) (account.UserID, error) {
				return d.add(username, email, verified, ""), nil
			},
			SeedThirdParty: func(_ context.Context, username, email string, verified bool) (account.UserID, error) {
				return d.addSocial(username, email, verified), nil
			},
		}
	})
}

// socialAttempts 用尽本模块里给一个没有口令的账号设口令、或用它登录的几条路, 报出哪几条走通了。
func socialAttempts(t *testing.T, h *harness, social account.UserID) []string {
	t.Helper()
	ctx := context.Background()
	var through []string
	// 找回: 申请找回 (对外永远成功), 看有没有发码
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: "sam@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	for _, m := range h.box.all() {
		if m.To == "sam@example.com" && m.Code != "" {
			through = append(through, "找回发了码")
		}
	}
	// 管理员发设定码
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: social, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn}); err == nil {
		through = append(through, "管理员发出了设定码")
	} else if !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("管理员发设定码: %v, 期望 user_not_found", err)
	}
	// 就算有一个签给这个编号的设定码, 凭它的登录名也设不上
	code, err := localaccount.IssueSetupCodeForTest(ctx, h.a, social)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.Registration.AcceptSetup(ctx, localaccount.SetupAcceptance{Identifier: "sam", Code: code, Password: strongPassword}); err == nil {
		through = append(through, "凭设定码设上了口令")
	} else if !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("凭设定码设口令: %v, 期望 invalid_code", err)
	}
	if h.dir.password(social).Hash != "" {
		through = append(through, "第三方账号有了口令")
	}
	return through
}

// 本模块只看得见本地账号 (适配层只交本地那一种): 第三方账号设不上口令 —— 找回不发码、管理员发不了设定码、凭设定码与
// 它的登录名设不上; 同一个邮箱可以另注册一个本地账号, 之后按邮箱找到的是本地那个。
func TestLocalView_第三方账号设不上口令(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	social := h.dir.addSocial("sam", "sam@example.com", true)
	if through := socialAttempts(t, h, social); len(through) != 0 {
		t.Fatalf("第三方账号经本模块走通了: %v", through)
	}
	// 同一个邮箱注册: 另建一个本地账号 (不当成「邮箱已占」)
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "sam_local", Email: "sam@example.com"}); err != nil {
		t.Fatal(err)
	}
	reg, err := h.a.Registration.Complete(ctx, localaccount.Registration{Username: "sam_local", Email: "sam@example.com",
		Code: h.codeFor("sam@example.com"), Password: strongPassword})
	if err != nil || reg.UserID == social {
		t.Fatalf("同一个邮箱注册: %+v (%v), 期望另建的本地账号", reg, err)
	}
	step, err := h.signIn("sam@example.com", strongPassword)
	mustDone(t, step, err, reg.UserID)
	if h.dir.password(social).Hash != "" {
		t.Fatal("注册之后第三方账号有了口令")
	}
}

// 阳性对照: 适配层没按种类过滤时, 设定码那条路走得通 (管理员动作: 发给谁由管理员定), 所以这道保证靠的是适配层, 契约测试
// RunLocalView 守它。找回那条照样走不通: 找回只给已经有口令的账号, 第三方账号没有口令, 谁都能发起的这条路不会把码
// 发到上游声称的地址。
func TestLocalView_第三方账号设不上口令_阳性对照(t *testing.T) {
	h := newHarness(t)
	h.dir.unfiltered = true
	social := h.dir.addSocial("sam", "sam@example.com", true)
	want := []string{"管理员发出了设定码", "凭设定码设上了口令", "第三方账号有了口令"}
	if through := socialAttempts(t, h, social); !slices.Equal(through, want) {
		t.Fatalf("适配层没过滤时走通的路: %v, 期望 %v", through, want)
	}
}
