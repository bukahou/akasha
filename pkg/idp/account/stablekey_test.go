package account_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 稳定键的冲突: 解绑之后又来登录、注销之后又来登录, 新账号都不能拿到原账号的稳定键 (否则各客户端的 sub 相同)。

func upstream(subject string) account.UpstreamIdentity {
	return account.UpstreamIdentity{Provider: "google", Subject: subject, Email: subject + "@example.com", EmailVerified: true}
}

func TestStableKey_解绑之后再登录改用随机值(t *testing.T) {
	ctx := context.Background()
	repo := account.NewMemoryStore()
	svc := account.NewService(repo, account.WithPolicy(account.Policy{Username: account.NoUsername}))
	first, created, err := svc.SignInWithUpstream(ctx, upstream("g-1"))
	if err != nil || !created {
		t.Fatalf("首登: (%v, %v)", created, err)
	}
	if first.InternalID != account.DeriveInternalID("google", "g-1") {
		t.Fatal("首登的稳定键不是派生值")
	}
	// 原账号把这个上游身份解绑了 (另有本地口令)
	if err := repo.RemoveIdentity(ctx, first.ID, "google", "g-1"); err != nil {
		t.Fatal(err)
	}
	again, created, err := svc.SignInWithUpstream(ctx, upstream("g-1"))
	if err != nil || !created {
		t.Fatalf("解绑之后再登录: (%v, %v), 期望另建一个账号", created, err)
	}
	if again.ID == first.ID || again.InternalID == first.InternalID {
		t.Fatalf("新账号 %q 的稳定键与原账号 %q 相同: 两个人对每个客户端会算出同一个 sub", again.ID, first.ID)
	}
	if again.InternalID == account.DeriveInternalID("google", "g-1") || len(again.InternalID) != 64 {
		t.Errorf("改用的不是随机值: %q", again.InternalID)
	}
	// 之后照常按上游身份登录进新账号
	if u, created, err := svc.SignInWithUpstream(ctx, upstream("g-1")); err != nil || created || u.ID != again.ID {
		t.Errorf("再登录一次: (%v, %v, %v), 期望登进新账号", u, created, err)
	}
}

func TestStableKey_注销之后再登录改用随机值(t *testing.T) {
	ctx := context.Background()
	repo, tombs := account.NewMemoryStore(), tombstoneSet{}
	svc := account.NewService(repo, account.WithTombstones(tombs))
	first, _, err := svc.SignInWithUpstream(ctx, upstream("g-2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tombs.BuryStableKey(ctx, account.StableKeyDigest(first.InternalID), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteUser(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	again, created, err := svc.SignInWithUpstream(ctx, upstream("g-2"))
	if err != nil || !created {
		t.Fatalf("注销之后再登录: (%v, %v)", created, err)
	}
	if again.InternalID == first.InternalID {
		t.Fatal("新账号拿到了已注销账号的稳定键: 下游里属于已注销账号的数据会连到新账号上")
	}

	// 阳性对照: 没有墓碑时同样的顺序会拿回同一个稳定键 (唯一约束挡不住已删的行)
	repo2 := account.NewMemoryStore()
	plain := account.NewService(repo2)
	u1, _, err := plain.SignInWithUpstream(ctx, upstream("g-3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := repo2.DeleteUser(ctx, u1.ID); err != nil {
		t.Fatal(err)
	}
	u2, _, err := plain.SignInWithUpstream(ctx, upstream("g-3"))
	if err != nil || u2.InternalID != u1.InternalID {
		t.Fatalf("对照: 没有墓碑时 (%v), 期望拿回同一个稳定键", err)
	}
}

// tombstoneSet 墓碑的最小实现 (契约在 store/storetest.RunTombstones; 本包的测试不引用 store, 免得账号包的依赖面变大)。
type tombstoneSet map[string]bool

func (t tombstoneSet) BuryStableKey(_ context.Context, digest string, _ time.Time) error {
	t[digest] = true
	return nil
}

func (t tombstoneSet) StableKeyBuried(_ context.Context, digest string) (bool, error) {
	return t[digest], nil
}

// failingTombstones 查墓碑失败。
type failingTombstones struct{}

func (failingTombstones) BuryStableKey(context.Context, string, time.Time) error {
	return errTombstones
}
func (failingTombstones) StableKeyBuried(context.Context, string) (bool, error) {
	return false, errTombstones
}

var errTombstones = errors.New("墓碑存储不可用")

func TestStableKey_查不了墓碑就不建号(t *testing.T) {
	repo := account.NewMemoryStore()
	svc := account.NewService(repo, account.WithTombstones(failingTombstones{}))
	if _, _, err := svc.SignInWithUpstream(context.Background(), upstream("g-4")); !errors.Is(err, errTombstones) {
		t.Fatalf("查墓碑失败时: %v, 期望登录失败 (不能在不知道是否注销过的情况下用派生值)", err)
	}
	if fi, _ := repo.GetIdentity(context.Background(), "google", "g-4"); fi != nil {
		t.Error("查墓碑失败却建了号")
	}
	// 已关联的身份不查墓碑: 老用户照常登录
	repo2 := account.NewMemoryStore()
	if _, _, err := account.NewService(repo2).SignInWithUpstream(context.Background(), upstream("g-5")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := account.NewService(repo2, account.WithTombstones(failingTombstones{})).SignInWithUpstream(context.Background(), upstream("g-5")); err != nil {
		t.Errorf("已关联的身份登录也查了墓碑: %v", err)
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
	first, _, err := svc.SignInWithUpstream(ctx, upstream("g-6"))
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RemoveIdentity(ctx, first.ID, "google", "g-6"); err != nil {
		t.Fatal(err)
	}
	// 不知道撞的是哪个约束: 宁可这次登录失败, 也不给出与原账号相同的稳定键
	if u, _, err := svc.SignInWithUpstream(ctx, upstream("g-6")); err == nil {
		t.Fatalf("登录成功了 (%v)", u.ID)
	}
}
