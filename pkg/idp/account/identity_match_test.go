package account_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// looseStore 查上游身份时不分大小写的存储 (表的排序规则不是按字节比较的数据库就是这样): 只差大小写的编号查到同一行,
// 唯一约束也按同一套规则撞。
type looseStore struct{ *account.MemoryStore }

func (s looseStore) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	ids, err := s.all(ctx)
	if err != nil {
		return nil, err
	}
	for _, fi := range ids {
		if strings.EqualFold(fi.Provider, provider) && strings.EqualFold(fi.Subject, subject) {
			return &fi, nil
		}
	}
	return nil, nil
}

func (s looseStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if got, err := s.GetIdentity(ctx, fi.Provider, fi.Subject); err != nil || got != nil {
		return errors.Join(errors.New("撞了上游身份的唯一约束"), err)
	}
	return s.MemoryStore.CreateUserWithIdentity(ctx, u, fi)
}

// all 存储里全部的上游身份 (内存存储的编号是连续的, 逐个问)。
func (s looseStore) all(ctx context.Context) ([]account.FederatedIdentity, error) {
	var out []account.FederatedIdentity
	for _, id := range []account.UserID{"mem-user-1", "mem-user-2", "mem-user-3"} {
		ids, err := s.ListIdentities(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

// 存储取回的不是问的那个上游身份 (编号只差大小写): 报错, 不登进别人的账号, 也不改别人的资料。
func TestSignIn_取回的上游身份必须逐字节相同(t *testing.T) {
	ctx := context.Background()
	store := looseStore{account.NewMemoryStore()}
	svc := account.NewService(store, account.WithLogger(slog.New(slog.DiscardHandler)))
	owner, _, err := svc.SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "idp", Subject: "alice", Email: "alice@example.test", Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []account.UpstreamIdentity{
		{Provider: "idp", Subject: "Alice", Email: "mallory@example.test", Name: "Mallory"},
		{Provider: "IDP", Subject: "alice", Email: "mallory@example.test", Name: "Mallory"},
	} {
		u, created, err := svc.SignInWithUpstream(ctx, id)
		if !errors.Is(err, account.ErrIdentityMismatch) || u != nil || created {
			t.Errorf("用 (%s, %s) 登录 → (%v, %v, %v), 期望 ErrIdentityMismatch", id.Provider, id.Subject, u, created, err)
		}
	}
	got, err := store.GetUserByID(ctx, owner.ID)
	if err != nil || got == nil || got.Email != "alice@example.test" || got.Name != "Alice" {
		t.Errorf("别人的资料被改了: (%+v, %v)", got, err)
	}
	// 逐字节相同的照常登录
	if u, created, err := svc.SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "idp", Subject: "alice", Name: "Alice"}); err != nil || created || u.ID != owner.ID {
		t.Errorf("本人再登录 → (%v, %v, %v)", u, created, err)
	}
}

// racingStore 建号那一刻另一个编号只差大小写的人先建好了: 头一次查不到, 建号撞约束, 重查交回别人的那一行。
type racingStore struct {
	looseStore
	lookups int
}

func (s *racingStore) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	s.lookups++
	if s.lookups == 1 {
		return nil, nil
	}
	return s.looseStore.GetIdentity(ctx, provider, subject)
}

func TestSignIn_建号失败后重查也核对(t *testing.T) {
	ctx := context.Background()
	store := &racingStore{looseStore: looseStore{account.NewMemoryStore()}, lookups: 1}
	svc := account.NewService(store, account.WithLogger(slog.New(slog.DiscardHandler)))
	if _, _, err := svc.SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "idp", Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	store.lookups = 0
	u, _, err := svc.SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "idp", Subject: "Alice"})
	if !errors.Is(err, account.ErrIdentityMismatch) || u != nil {
		t.Errorf("重查交回别人的上游身份 → (%v, %v), 期望 ErrIdentityMismatch", u, err)
	}
}

// 绑定时查归属同样核对: 不当成「已经是自己的」, 也不当成「属于别人」。
func TestLinkIdentity_取回的上游身份必须逐字节相同(t *testing.T) {
	ctx := context.Background()
	store := looseStore{account.NewMemoryStore()}
	svc := account.NewService(store, account.WithLogger(slog.New(slog.DiscardHandler)))
	owner, _, err := svc.SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "idp", Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	added, err := account.LinkIdentity(ctx, store, owner.ID, account.FederatedIdentity{Provider: "idp", Subject: "Alice"})
	if !errors.Is(err, account.ErrIdentityMismatch) || added {
		t.Errorf("绑定只差大小写的编号 → (%v, %v), 期望 ErrIdentityMismatch", added, err)
	}
}
