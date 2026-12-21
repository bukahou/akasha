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
	// beforeRemove 下一次 RemoveIdentity 动手之前跑一次 (插进一个并发的请求)
	beforeRemove func()
}

func localCount(n int) account.LocalMethods {
	return func(context.Context) (int, error) { return n, nil }
}

var errLinkerDown = errors.New("存储不可用 (测试注入)")

func (l *linkerTable) GetIdentity(_ context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return nil, errLinkerDown
	}
	for _, fi := range l.rows {
		if fi.Provider == provider && fi.Subject == subject {
			return &fi, nil
		}
	}
	return nil, nil
}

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
	if hook := l.beforeRemove; hook != nil {
		l.beforeRemove = nil
		hook()
	}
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
			err := account.UnlinkIdentity(ctx, l, "u1", "up", "a", localCount(c.local))
			if !errors.Is(err, c.want) {
				t.Fatalf("err %v, 期望 %v", err, c.want)
			}
			if c.want != nil && len(l.rows) != c.upstreams {
				t.Fatal("被拒时动了数据")
			}
		})
	}
	// 没绑在这个账号上 (上游编号不对、身份键不对、是别人的): ErrIdentityNotLinked, 什么都不动
	l := &linkerTable{rows: []account.FederatedIdentity{{UserID: "u1", Provider: "up", Subject: "a"}}}
	for name, c := range map[string]struct {
		user              account.UserID
		provider, subject string
	}{
		"上游编号不对":        {"u1", "up", "zzz"},
		"身份键不对 (传了上游名)": {"u1", "up-name", "a"},
		"别人的身份":         {"u2", "up", "a"},
	} {
		if err := account.UnlinkIdentity(ctx, l, c.user, c.provider, c.subject, localCount(1)); !errors.Is(err, account.ErrIdentityNotLinked) || len(l.rows) != 1 {
			t.Errorf("%s: %v, 期望 ErrIdentityNotLinked 且什么都不动", name, err)
		}
	}
}

// 并发地解绑仅剩的两个上游身份: 两边都在「还有两种」时数过, 删完再数一遍, 一种都不剩的那一方加回去 ⇒ 至少留下一种。
func TestUnlinkIdentity_并发去掉最后两种时至少留下一种(t *testing.T) {
	ctx := context.Background()
	l := &linkerTable{rows: []account.FederatedIdentity{{UserID: "u1", Provider: "up", Subject: "a"}, {UserID: "u1", Provider: "up", Subject: "b"}}}
	var second error
	l.beforeRemove = func() {
		// 第一个请求数完、动手之前, 另一个请求解绑了 b
		second = account.UnlinkIdentity(ctx, l, "u1", "up", "b", localCount(0))
	}
	first := account.UnlinkIdentity(ctx, l, "u1", "up", "a", localCount(0))
	if ids, _ := l.ListIdentities(ctx, "u1"); len(ids) == 0 {
		t.Fatalf("两个都解绑成功了, 账号一种登录方式都不剩 (%v, %v)", first, second)
	}
	if !errors.Is(first, account.ErrLastSignInMethod) && !errors.Is(second, account.ErrLastSignInMethod) {
		t.Fatalf("应有一方得到 ErrLastSignInMethod: %v, %v", first, second)
	}
}

// 已属别的账号: 库按 (provider, subject) 先查归属, 不只靠存储的唯一约束。
func TestLinkIdentity_先查归属(t *testing.T) {
	ctx := context.Background()
	l := &noUnique{linkerTable: &linkerTable{rows: []account.FederatedIdentity{{UserID: "u1", Provider: "up", Subject: "s1"}}}}
	if _, err := account.LinkIdentity(ctx, l, "u2", account.FederatedIdentity{Provider: "up", Subject: "s1"}); !errors.Is(err, account.ErrIdentityTaken) {
		t.Fatalf("表里没有唯一约束时也应挡住: %v", err)
	}
	if ids, _ := l.ListIdentities(ctx, "u2"); len(ids) != 0 {
		t.Fatal("别人的身份被绑了过来")
	}
}

// noUnique 表里没有 (provider, subject) 的唯一约束。
type noUnique struct{ *linkerTable }

func (n *noUnique) AddIdentity(_ context.Context, id account.UserID, fi account.FederatedIdentity) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	fi.UserID = id
	n.rows = append(n.rows, fi)
	return nil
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
