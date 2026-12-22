package storetest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/op"
)

// runSettle 兑换与续期的两个方法: 作废旧的与登记 next 是同一个原子动作。
func runSettle(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	// 两种旧凭证: 登记一张可用的, 用它换 next
	type settler struct {
		seed   func(t *testing.T, e Env, name string, expires time.Time)
		settle func(e Env, name string, now time.Time, next *op.RefreshToken) (bool, error)
		used   func(t *testing.T, e Env, name string) bool
	}
	settlers := map[string]settler{
		"授权码: ExchangeCode": {
			func(t *testing.T, e Env, name string, expires time.Time) {
				e.insertCode(t, op.AuthCode{CodeHash: e.hashOf(name), UserID: e.Users[0], ExpiresAt: expires})
			},
			func(e Env, name string, now time.Time, next *op.RefreshToken) (bool, error) {
				return e.Records.ExchangeCode(ctx, e.hashOf(name), now, next)
			},
			func(t *testing.T, e Env, name string) bool { return e.code(t, e.hashOf(name)).Consumed },
		},
		"refresh: RotateRefresh": {
			func(t *testing.T, e Env, name string, expires time.Time) {
				e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf(name), FamilyID: "f-" + e.Tag, UserID: e.Users[0], ExpiresAt: expires})
			},
			func(e Env, name string, now time.Time, next *op.RefreshToken) (bool, error) {
				return e.Records.RotateRefresh(ctx, e.hashOf(name), now, next)
			},
			func(t *testing.T, e Env, name string) bool {
				rt := e.refresh(t, e.hashOf(name))
				if rt.Revoked != (rt.ReplacedAt != nil) {
					t.Errorf("%s: 已吊销 = %v、换掉的时刻 = %v, 两样要一起写", name, rt.Revoked, rt.ReplacedAt)
				}
				return rt.Revoked
			},
		},
	}
	nextOf := func(e Env, name string, later time.Time) *op.RefreshToken {
		started, authed, replaced := authTime.Add(time.Minute), authTime, authTime.Add(time.Hour)
		return &op.RefreshToken{TokenHash: e.hashOf(name), FamilyID: "f-" + e.Tag, UserID: e.Users[0], ClientID: e.Tag, Scope: "api.read",
			ExpiresAt: later, AuthTime: &authed, FamilyStartedAt: &started, ReplacedAt: &replaced, Resource: "https://api.example.test/mcp"}
	}

	for name, s := range settlers {
		t.Run(name+" 标上旧的, 同时登记 next: 每一项原样存, 编号写回", func(t *testing.T) {
			e := newEnv(t)
			now, later, _ := clock()
			s.seed(t, e, "old", later)
			next := nextOf(e, "next", later)
			if ok, err := s.settle(e, "old", now, next); err != nil || !ok {
				t.Fatalf("(%v, %v), 期望换成", ok, err)
			}
			if !s.used(t, e, "old") {
				t.Error("换成之后旧的仍可用")
			}
			got := e.refresh(t, e.hashOf("next"))
			if next.ID == 0 || got.ID != next.ID {
				t.Errorf("编号没写回: next 是 %d, 库里是 %d", next.ID, got.ID)
			}
			if !got.AuthTime.Equal(*next.AuthTime) || !got.FamilyStartedAt.Equal(*next.FamilyStartedAt) || got.ReplacedAt == nil ||
				!got.ReplacedAt.Equal(*next.ReplacedAt) || !got.ExpiresAt.Equal(later) {
				t.Errorf("时刻不符: %+v", got)
			}
			got.AuthTime, got.FamilyStartedAt, got.ReplacedAt, got.ExpiresAt = next.AuthTime, next.FamilyStartedAt, next.ReplacedAt, next.ExpiresAt
			if *got != *next {
				t.Errorf("登记的 next 与给的不同\n  得到: %+v\n  期望: %+v", *got, *next)
			}
		})

		t.Run(name+" 没标上时 next 不登记", func(t *testing.T) {
			e := newEnv(t)
			now, later, earlier := clock()
			s.seed(t, e, "expired", earlier)
			s.seed(t, e, "used", later)
			if ok, err := s.settle(e, "used", now, nil); err != nil || !ok {
				t.Fatal(ok, err)
			}
			for _, old := range []string{"expired", "used", "never"} {
				if ok, err := s.settle(e, old, now, nextOf(e, "next-of-"+old, later)); err != nil || ok {
					t.Errorf("%s: (%v, %v), 期望没标上", old, ok, err)
				}
				if rt, err := e.Records.FindRefresh(ctx, e.hashOf("next-of-"+old)); err != nil || rt != nil {
					t.Errorf("%s: 没标上却登记了 next (%+v, %v)", old, rt, err)
				}
			}
		})

		t.Run(name+" next 登记不进去时报错, 旧的没动", func(t *testing.T) {
			e := newEnv(t)
			now, later, _ := clock()
			s.seed(t, e, "old", later)
			e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("taken"), UserID: e.Users[0], ExpiresAt: later})
			if ok, err := s.settle(e, "old", now, nextOf(e, "taken", later)); err == nil || ok {
				t.Fatalf("哈希已被占用: (%v, %v), 期望报错", ok, err)
			}
			if s.used(t, e, "old") {
				t.Error("登记失败, 旧的却作废了: 客户端拿它重试会被当成重放")
			}
			if ok, err := s.settle(e, "old", now, nextOf(e, "next", later)); err != nil || !ok {
				t.Errorf("失败之后重试: (%v, %v)", ok, err)
			}
		})

		t.Run(name+" 并发: 恰好一个换成; 没换成的看得见换成的那一方登记的 next", func(t *testing.T) {
			for round := range 5 {
				e := newEnv(t)
				now, later, _ := clock()
				s.seed(t, e, "old", later)
				names := make(chan int, concurrency)
				for i := range concurrency {
					names <- i
				}
				wins, errs := race(func() (bool, error) {
					ok, err := s.settle(e, "old", now, nextOf(e, fmt.Sprintf("next-%d", <-names), later))
					if err != nil || ok {
						return ok, err
					}
					// 判出重放的一方作废整组; 换成的那一方登记的那一张这时必须已经在组里
					n, err := e.Records.RevokeFamily(ctx, "f-"+e.Tag)
					if err == nil && n > 1 {
						err = fmt.Errorf("组里有 %d 张可用的", n)
					}
					return false, err
				})
				if len(errs) != 0 || wins != 1 {
					t.Fatalf("第 %d 轮: %d 个并发调用中 %d 个换成 (错误 %v), 期望恰好 1 个", round, concurrency, wins, errs)
				}
				registered := 0
				for i := range concurrency {
					rt, err := e.Records.FindRefresh(ctx, e.hashOf(fmt.Sprintf("next-%d", i)))
					if err != nil {
						t.Fatal(err)
					}
					if rt == nil {
						continue
					}
					registered++
					if !rt.Revoked {
						t.Errorf("第 %d 轮: 作废整组之后, 换成的那一方登记的那一张还能用", round)
					}
				}
				if registered != 1 {
					t.Errorf("第 %d 轮: 登记了 %d 张 next, 期望 1", round, registered)
				}
			}
		})
	}

	t.Run("refresh: 作废的时刻带小数时, 那一刻起就用不了", func(t *testing.T) {
		e := newEnv(t)
		now, later, _ := clock()
		at := now.Add(900 * time.Millisecond)
		family := "f-" + e.Tag
		for name, expire := range map[string]func() (int64, error){
			"ExpireFamily":  func() (int64, error) { return e.Records.ExpireFamily(ctx, family, at) },
			"ExpireRefresh": func() (int64, error) { return e.Records.ExpireRefresh(ctx, e.hashOf("ExpireRefresh"), at) },
			"ExpireGrant": func() (int64, error) {
				return e.Records.ExpireGrant(ctx, e.Users[0], e.Tag, "https://api.example.test/mcp", at)
			},
		} {
			rt := op.RefreshToken{TokenHash: e.hashOf(name), UserID: e.Users[0], ExpiresAt: later}
			switch name {
			case "ExpireFamily":
				rt.FamilyID = family
			case "ExpireGrant":
				rt.Resource = "https://api.example.test/mcp"
			}
			e.insertRefresh(t, rt)
			if n, err := expire(); err != nil || n != 1 {
				t.Fatalf("%s: %d 条 (%v), 期望 1", name, n, err)
			}
			if got := e.refresh(t, e.hashOf(name)).ExpiresAt; got.After(at) {
				t.Errorf("%s: 在 %v 作废, 存成了 %v —— 这段时间里凭证还能用", name, at, got)
			}
		}
	})

	t.Run("refresh: 换掉的时刻往早里截到秒; 整组吊销的不写它", func(t *testing.T) {
		e := newEnv(t)
		now, later, _ := clock()
		family := "f-" + e.Tag
		for _, name := range []string{"rotated", "sibling"} {
			e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf(name), FamilyID: family, UserID: e.Users[0], ExpiresAt: later})
		}
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("rotated"), now.Add(900*time.Millisecond), nil); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if n, err := e.Records.RevokeFamily(ctx, family); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if at := e.refresh(t, e.hashOf("rotated")).ReplacedAt; at == nil || !at.Equal(now) {
			t.Errorf("换掉的时刻 = %v, 期望 %v (进位成晚于真实的, 重用宽限就长了)", at, now)
		}
		if at := e.refresh(t, e.hashOf("sibling")).ReplacedAt; at != nil {
			t.Errorf("整组吊销写了换掉的时刻 %v: 它不是被续期换掉的, 没有重用宽限", at)
		}
	})
}
