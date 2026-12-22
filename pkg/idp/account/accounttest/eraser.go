package accounttest

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// RunEraser 注销时停用与删用户 (account.Eraser) 的契约。Env.Store 要同时实现 account.Eraser。
//
// 编排 (account.Deletion) 某一步失败后会从头再跑, 所以两步都要幂等: 用户已不存在时返回 nil。另核对: 停用之后不能用,
// 再停用照旧; 删掉的是用户与它的全部上游身份 (之后同一个上游身份能重新建号); 只动这一个账号。
func RunEraser(t *testing.T, newEnv func(t *testing.T) Env) {
	t.Helper()
	ctx := context.Background()
	open := func(t *testing.T) (Env, account.Eraser) {
		t.Helper()
		e := newEnv(t)
		eraser, ok := e.Store.(account.Eraser)
		if !ok {
			t.Fatalf("存储 %T 没有实现 account.Eraser", e.Store)
		}
		return e, eraser
	}

	t.Run("停用: 之后不能用, 上游身份还在; 可以重跑", func(t *testing.T) {
		e, eraser := open(t)
		u, fi := e.mustCreate(ctx, t, "a")
		other, _ := e.mustCreate(ctx, t, "b")
		for range 2 {
			if err := eraser.MarkDeleting(ctx, u.ID); err != nil {
				t.Fatalf("停用: %v", err)
			}
			got, err := e.Store.GetUserByID(ctx, u.ID)
			if err != nil || got == nil || got.Usable() {
				t.Fatalf("停用之后取回 (%+v, %v), 期望还在、不能用", got, err)
			}
		}
		if got, err := e.Store.GetIdentity(ctx, fi.Provider, fi.Subject); err != nil || got == nil || got.UserID != u.ID {
			t.Errorf("停用之后上游身份 (%+v, %v), 期望还属于 %q (删掉的话, 再登录会另建一个账号)", got, err, u.ID)
		}
		e.wantUsable(ctx, t, other)
	})

	t.Run("删用户: 用户与它的全部上游身份都没了; 可以重跑; 只动这一个账号", func(t *testing.T) {
		e, eraser := open(t)
		u, fi := e.mustCreate(ctx, t, "a")
		other, otherIdentity := e.mustCreate(ctx, t, "b")
		identities := []account.FederatedIdentity{*fi}
		if links, ok := e.Store.(account.IdentityLinker); ok { // 一个账号能有几个上游身份的存储: 全部都要删
			second := account.FederatedIdentity{Provider: Provider, Subject: e.Tag + "-a-second"}
			if err := links.AddIdentity(ctx, u.ID, second); err != nil {
				t.Fatalf("加第二个上游身份: %v", err)
			}
			identities = append(identities, second)
		}
		if err := eraser.MarkDeleting(ctx, u.ID); err != nil {
			t.Fatalf("停用: %v", err)
		}
		for range 2 {
			if err := eraser.DeleteUser(ctx, u.ID); err != nil {
				t.Fatalf("删用户: %v", err)
			}
			if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got != nil {
				t.Fatalf("删掉之后按编号取回 (%+v, %v), 期望 (nil, nil)", got, err)
			}
			for _, x := range identities {
				if got, err := e.Store.GetIdentity(ctx, x.Provider, x.Subject); err != nil || got != nil {
					t.Fatalf("删掉之后按上游身份 %q 取回 (%+v, %v), 期望 (nil, nil) —— 留下的关联指向不存在的用户, 这个人再也登录不了", x.Subject, got, err)
				}
			}
		}
		e.wantUsable(ctx, t, other)
		if got, err := e.Store.GetIdentity(ctx, otherIdentity.Provider, otherIdentity.Subject); err != nil || got == nil || got.UserID != other.ID {
			t.Errorf("别人的上游身份 (%+v, %v), 期望还属于 %q", got, err, other.ID)
		}
		again, _ := e.mustCreate(ctx, t, "a")
		if again.ID == u.ID {
			t.Errorf("同一个上游身份重新建号用回了旧编号 %q", u.ID)
		}
		e.wantUsable(ctx, t, again)
	})

	t.Run("用户不存在: 两步都返回 nil, 不碰别人", func(t *testing.T) {
		e, eraser := open(t)
		other, _ := e.mustCreate(ctx, t, "b")
		missing := account.UserID(e.Tag + "-missing")
		if err := eraser.MarkDeleting(ctx, missing); err != nil {
			t.Errorf("停用不存在的用户: %v, 期望 nil (删掉之后重跑注销会走到这里)", err)
		}
		if err := eraser.DeleteUser(ctx, missing); err != nil {
			t.Errorf("删不存在的用户: %v, 期望 nil", err)
		}
		e.wantUsable(ctx, t, other)
	})
}

// mustCreate 建一个本用例独有的账号 (同一个 label 是同一个上游身份)。
func (e Env) mustCreate(ctx context.Context, t *testing.T, label string) (*account.User, *account.FederatedIdentity) {
	t.Helper()
	u, fi := e.newUser(label)
	if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
		t.Fatalf("建号 %q: %v", label, err)
	}
	return u, fi
}

// wantUsable 这个账号还在、能用。
func (e Env) wantUsable(ctx context.Context, t *testing.T, u *account.User) {
	t.Helper()
	if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || !got.Usable() {
		t.Errorf("账号 %q 取回 (%+v, %v), 期望还在、能用", u.ID, got, err)
	}
}
