package account

import (
	"context"
	"errors"
	"testing"
)

// noIDStore 建号成功却不写回编号的存储 (违反约定的实现)。
type noIDStore struct{ *MemoryStore }

func (s noIDStore) CreateUserWithIdentity(ctx context.Context, u *User, fi *FederatedIdentity) error {
	err := s.MemoryStore.CreateUserWithIdentity(ctx, u, fi)
	u.ID, fi.UserID = "", ""
	return err
}

// TestResolve_存储没写回编号 建号后拿不到编号就返回错误, 不交出一个没有编号的用户
// (否则会拿空编号签授权码, 兑换时才以「查不到人」失败, 离原因很远)。
func TestResolve_存储没写回编号(t *testing.T) {
	svc := NewService(noIDStore{NewMemoryStore()})
	u, err := svc.ResolveUpstreamIdentity(context.Background(), UpstreamIdentity{Provider: "p", Subject: "s", Name: "n"})
	if u != nil || !errors.Is(err, errNoUserIDWritten) {
		t.Fatalf("得到 (%+v, %v), 期望 errNoUserIDWritten", u, err)
	}
	// 对照: 守约的存储照常建号
	if u, err := NewService(NewMemoryStore()).ResolveUpstreamIdentity(context.Background(),
		UpstreamIdentity{Provider: "p", Subject: "s", Name: "n"}); err != nil || u == nil || u.ID == "" {
		t.Fatalf("守约的存储: (%+v, %v)", u, err)
	}
}
