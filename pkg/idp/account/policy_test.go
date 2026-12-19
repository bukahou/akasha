package account

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestPolicy_零值是默认做法 不给策略: 用户名按默认算法起 (邮箱前缀), 新身份都准。
func TestPolicy_零值是默认做法(t *testing.T) {
	s := NewService(NewMemoryStore(), WithPolicy(Policy{}))
	u, err := s.ResolveUpstreamIdentity(t.Context(), UpstreamIdentity{Provider: "up", Subject: "1", Email: "alice@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" {
		t.Errorf("用户名 = %q, 期望默认算法给的 alice", u.Username)
	}
}

// TestPolicy_用户名 应用给的起名规则: 拿到上游身份与占用查询; 返回空串 = 不用用户名 (展示名缺省时也不拿它补)。
func TestPolicy_用户名(t *testing.T) {
	store := NewMemoryStore()
	var sawTaken bool
	s := NewService(store, WithPolicy(Policy{
		Username: func(ctx context.Context, id UpstreamIdentity, taken func(string) (bool, error)) (string, error) {
			if used, err := taken("alice"); err != nil || used {
				t.Errorf("占用查询: %v, %v", used, err)
			}
			sawTaken = true
			if strings.HasPrefix(id.Subject, "no-name") {
				return "", nil
			}
			return "u-" + id.Subject, nil
		},
	}))
	u, err := s.ResolveUpstreamIdentity(t.Context(), UpstreamIdentity{Provider: "up", Subject: "1", Email: "alice@example.test", Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "u-1" || !sawTaken {
		t.Errorf("用户名 = %q, 期望应用的规则给的 u-1", u.Username)
	}
	none, err := s.ResolveUpstreamIdentity(t.Context(), UpstreamIdentity{Provider: "up", Subject: "no-name", Email: "b@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if none.Username != "" || none.Name != "" {
		t.Errorf("不用用户名时: 用户名 %q, 展示名 %q, 期望都为空", none.Username, none.Name)
	}
	// 第二个没有用户名的账号: 空用户名不算占用
	second, err := s.ResolveUpstreamIdentity(t.Context(), UpstreamIdentity{Provider: "up", Subject: "no-name-2", Email: "c@example.test"})
	if err != nil || second.ID == none.ID {
		t.Fatalf("第二个没有用户名的账号建不出来: %v", err)
	}

	// 起名失败: 不建号
	failing := NewService(NewMemoryStore(), WithPolicy(Policy{
		Username: func(context.Context, UpstreamIdentity, func(string) (bool, error)) (string, error) {
			return "", errors.New("起不出名字")
		},
	}))
	if _, err := failing.ResolveUpstreamIdentity(t.Context(), UpstreamIdentity{Provider: "up", Subject: "x"}); err == nil {
		t.Error("起名失败却建了号")
	}
}

// TestPolicy_准入 不准的新身份以 ErrNotAdmitted 失败, 什么都不写; 已关联的身份不再问。
func TestPolicy_准入(t *testing.T) {
	store := NewMemoryStore()
	admit := true
	asked := 0
	s := NewService(store, WithPolicy(Policy{Admit: func(_ context.Context, id UpstreamIdentity) bool {
		asked++
		return admit
	}}))
	id := UpstreamIdentity{Provider: "up", Subject: "1", Email: "a@example.test"}
	if _, err := s.ResolveUpstreamIdentity(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	admit = false
	// 已关联的身份: 不再问准入, 照常登录
	if _, err := s.ResolveUpstreamIdentity(t.Context(), id); err != nil || asked != 1 {
		t.Errorf("已关联的身份: err %v, 问了 %d 次准入, 期望 1 次", err, asked)
	}
	stranger := UpstreamIdentity{Provider: "up", Subject: "2", Email: "b@example.test"}
	if _, err := s.ResolveUpstreamIdentity(t.Context(), stranger); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("不准的新身份: %v, 期望 ErrNotAdmitted", err)
	}
	if fi, _ := store.GetIdentity(t.Context(), "up", "2"); fi != nil {
		t.Error("不准的新身份留下了关联")
	}
	if taken, _ := store.ExistsUsername(t.Context(), "b"); taken {
		t.Error("不准的新身份留下了账号")
	}
}

// TestPolicy_登录通知 建号与再次登录各通知一次 (created 分得清); 通知 panic 不影响登录; 失败的登录不通知。
func TestPolicy_登录通知(t *testing.T) {
	store := NewMemoryStore()
	type call struct {
		subject string
		created bool
		userID  UserID
	}
	var calls []call
	panicky := false
	s := NewService(store, WithPolicy(Policy{OnSignIn: func(_ context.Context, u *User, id UpstreamIdentity, created bool) {
		calls = append(calls, call{id.Subject, created, u.ID})
		if panicky {
			panic("通知方出错")
		}
	}}))
	id := UpstreamIdentity{Provider: "up", Subject: "1", Email: "a@example.test"}
	first, err := s.ResolveUpstreamIdentity(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	panicky = true
	again, err := s.ResolveUpstreamIdentity(t.Context(), id)
	if err != nil || again.ID != first.ID {
		t.Fatalf("通知 panic 之后这次登录: %v", err)
	}
	if len(calls) != 2 || calls[0] != (call{"1", true, first.ID}) || calls[1] != (call{"1", false, first.ID}) {
		t.Errorf("通知 = %+v, 期望建号一次 (created) + 登录一次", calls)
	}
	if err := store.SetEnabled(first.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveUpstreamIdentity(t.Context(), id); !errors.Is(err, ErrUserBanned) || len(calls) != 2 {
		t.Errorf("停用的账号: %v, 通知 %d 次, 期望不通知", err, len(calls))
	}
}
