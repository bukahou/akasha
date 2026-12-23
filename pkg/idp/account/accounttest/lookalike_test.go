package accounttest

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// foldingStore 上游编号不分大小写的存储 (排序规则选错了的表)。
type foldingStore struct {
	*account.MemoryStore
	byFold map[string]*account.FederatedIdentity
}

func (s foldingStore) GetIdentity(_ context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	return s.byFold[strings.ToLower(provider+"\x00"+subject)], nil
}

func (s foldingStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if err := s.MemoryStore.CreateUserWithIdentity(ctx, u, fi); err != nil {
		return err
	}
	s.byFold[strings.ToLower(fi.Provider+"\x00"+fi.Subject)] = fi
	return nil
}

// 契约认得出排序规则选错的存储, 又不冤枉按字节比较的。
func TestLookalikeProblems(t *testing.T) {
	folding := foldingStore{MemoryStore: account.NewMemoryStore(), byFold: map[string]*account.FederatedIdentity{}}
	if got := lookalikeProblems(t.Context(), Env{Store: folding, Tag: "t1"}); len(got) != 1 || !strings.Contains(got[0], "-lookalike-X") {
		t.Errorf("不分大小写的存储: 查出 %q, 期望只差大小写的那一项", got)
	}
	if got := lookalikeProblems(t.Context(), Env{Store: account.NewMemoryStore(), Tag: "t2"}); len(got) != 0 {
		t.Errorf("按字节比较的存储: 查出 %q", got)
	}
}
