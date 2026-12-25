package account_test

import (
	"context"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 稳定键的冲突: 派生值已属于别的用户时, 新账号不能拿到同一个稳定键 (否则两个人在每个客户端的 sub 相同)。

func upstream(subject string) account.UpstreamIdentity {
	return account.UpstreamIdentity{Provider: "google", Subject: subject, Email: subject + "@example.com", EmailVerified: true}
}

// occupy 建一个别的账号, 它的稳定键等于上游身份 (google, subject) 的派生值。
func occupy(t *testing.T, repo account.Store, subject string) *account.User {
	t.Helper()
	u := &account.User{InternalID: account.DeriveInternalID("google", subject), Enabled: true}
	fi := &account.FederatedIdentity{Provider: "google", Subject: subject + "-other"}
	if err := repo.CreateUserWithIdentity(context.Background(), u, fi); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestStableKey_派生值被占用时改用随机值(t *testing.T) {
	ctx := context.Background()
	repo := account.NewMemoryStore()
	svc := account.NewService(repo, account.WithPolicy(account.Policy{Username: account.NoUsername}))
	first := occupy(t, repo, "g-1")
	again, created, err := svc.SignInWithUpstream(ctx, upstream("g-1"))
	if err != nil || !created {
		t.Fatalf("派生值被占用时登录: (%v, %v), 期望另建一个账号", created, err)
	}
	if again.ID == first.ID || again.InternalID == first.InternalID {
		t.Fatalf("新账号 %q 的稳定键与原账号 %q 相同: 两个人对每个客户端会算出同一个 sub", again.ID, first.ID)
	}
	if len(again.InternalID) != 64 {
		t.Errorf("改用的不是随机值: %q", again.InternalID)
	}
	// 之后照常按上游身份登录进新账号
	if u, created, err := svc.SignInWithUpstream(ctx, upstream("g-1")); err != nil || created || u.ID != again.ID {
		t.Errorf("再登录一次: (%v, %v, %v), 期望登进新账号", u, created, err)
	}
}

// genericConflicts 撞稳定键时不报 ErrInternalIDTaken 的旧存储。
type genericConflicts struct{ *account.MemoryStore }

func (g genericConflicts) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if err := g.MemoryStore.CreateUserWithIdentity(ctx, u, fi); err != nil {
		return errors.New("撞了唯一约束")
	}
	return nil
}

func TestStableKey_不区分冲突的存储撞稳定键时登录失败(t *testing.T) {
	ctx := context.Background()
	repo := genericConflicts{account.NewMemoryStore()}
	svc := account.NewService(repo)
	occupy(t, repo, "g-6")
	// 不知道撞的是哪个约束: 宁可这次登录失败, 也不给出与原账号相同的稳定键
	if u, _, err := svc.SignInWithUpstream(ctx, upstream("g-6")); err == nil {
		t.Fatalf("登录成功了 (%v)", u.ID)
	}
}
