package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// linkerTable IdentityLinker 的内存替身: (provider, subject) 全表唯一 (与数据库的唯一约束相当)。
type linkerTable struct {
	mu   sync.Mutex
	rows []account.FederatedIdentity
	fail bool
}

var errLinkerDown = errors.New("存储不可用 (测试注入)")

func (l *linkerTable) ListIdentities(_ context.Context, id account.UserID) ([]account.FederatedIdentity, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return nil, errLinkerDown
	}
	var out []account.FederatedIdentity
	for _, fi := range l.rows {
		if fi.UserID == id {
			out = append(out, fi)
		}
	}
	return out, nil
}

func (l *linkerTable) AddIdentity(_ context.Context, id account.UserID, fi account.FederatedIdentity) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.rows {
		if x.Provider == fi.Provider && x.Subject == fi.Subject {
			return account.ErrIdentityTaken
		}
	}
	fi.UserID = id
	l.rows = append(l.rows, fi)
	return nil
}

func (l *linkerTable) RemoveIdentity(_ context.Context, id account.UserID, provider, subject string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rows = slices.DeleteFunc(l.rows, func(x account.FederatedIdentity) bool {
		return x.UserID == id && x.Provider == provider && x.Subject == subject
	})
	return nil
}

func TestLinkIdentity_一个上游身份只属于一个账号(t *testing.T) {
	ctx := context.Background()
	l := &linkerTable{}
	added, err := account.LinkIdentity(ctx, l, "u1", account.FederatedIdentity{Provider: "up", Subject: "s1"})
	if err != nil || !added {
		t.Fatalf("第一次绑定: %v, %v", added, err)
	}
	// 已属本账号: 幂等成功, 不再写
	added, err = account.LinkIdentity(ctx, l, "u1", account.FederatedIdentity{Provider: "up", Subject: "s1"})
	if err != nil || added || len(l.rows) != 1 {
		t.Fatalf("再绑一次: added %v, err %v, 行数 %d", added, err, len(l.rows))
	}
	// 已属别的账号: 不合并
	if _, err := account.LinkIdentity(ctx, l, "u2", account.FederatedIdentity{Provider: "up", Subject: "s1"}); !errors.Is(err, account.ErrIdentityTaken) {
		t.Fatalf("别人的身份: %v, 期望 ErrIdentityTaken", err)
	}
	if ids, _ := l.ListIdentities(ctx, "u2"); len(ids) != 0 {
		t.Fatal("别人的身份被绑了过来")
	}
	// 缺字段
	if _, err := account.LinkIdentity(ctx, l, "u1", account.FederatedIdentity{Provider: "up"}); err == nil {
		t.Fatal("没有上游编号也绑上了")
	}
	// 存储故障不是「已被占」
	l.fail = true
	if _, err := account.LinkIdentity(ctx, l, "u3", account.FederatedIdentity{Provider: "up", Subject: "s9"}); err == nil || errors.Is(err, account.ErrIdentityTaken) {
		t.Fatalf("存储故障: %v", err)
	}
}

// 「最后一种」在口令与上游的各种组合下: 只有在去掉之后还剩至少一种时才能去掉。
func TestUnlinkIdentity_最后一种不能去掉(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		upstreams int
		local     int
		want      error
	}{
		{"只有一个上游", 1, 0, account.ErrLastSignInMethod},
		{"一个上游 + 口令", 1, 1, nil},
		{"两个上游", 2, 0, nil},
		{"两个上游 + 口令", 2, 1, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := &linkerTable{}
			for i := range c.upstreams {
				l.rows = append(l.rows, account.FederatedIdentity{UserID: "u1", Provider: "up", Subject: string(rune('a' + i))})
			}
			removed, err := account.UnlinkIdentity(ctx, l, "u1", "up", "a", c.local)
			if !errors.Is(err, c.want) || (c.want == nil) != removed {
				t.Fatalf("removed %v, err %v, 期望 %v", removed, err, c.want)
			}
			if c.want != nil && len(l.rows) != c.upstreams {
				t.Fatal("被拒时动了数据")
			}
		})
	}
	// 本来就没绑: 成功, 什么都不动
	l := &linkerTable{rows: []account.FederatedIdentity{{UserID: "u1", Provider: "up", Subject: "a"}}}
	if removed, err := account.UnlinkIdentity(ctx, l, "u1", "up", "zzz", 0); err != nil || removed {
		t.Fatalf("没绑的身份: %v, %v", removed, err)
	}
	// 别人的身份不能经我解绑
	if removed, err := account.UnlinkIdentity(ctx, l, "u2", "up", "a", 1); err != nil || removed || len(l.rows) != 1 {
		t.Fatalf("别人的身份: %v, %v", removed, err)
	}
}

func TestSignInMethodCount(t *testing.T) {
	cases := []struct {
		c         account.SignInMethodCount
		removable bool
	}{
		{account.SignInMethodCount{}, false},
		{account.SignInMethodCount{Local: 1}, false},
		{account.SignInMethodCount{Upstreams: 1}, false},
		{account.SignInMethodCount{Upstreams: 1, Local: 1}, true},
		{account.SignInMethodCount{Upstreams: 3}, true},
	}
	for _, c := range cases {
		if got := c.c.Removable(); got != c.removable {
			t.Errorf("%+v.Removable() = %v", c.c, got)
		}
	}
	if err := (account.SignInMethodCount{Upstreams: 2, Local: 1}).CheckRemoval(3); !errors.Is(err, account.ErrLastSignInMethod) {
		t.Errorf("一次去掉全部三种: %v", err)
	}
}
