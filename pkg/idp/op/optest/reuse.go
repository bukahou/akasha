package optest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/op"
)

// 续期重用宽限的契约: 刚换掉的那一张在宽限内又来, 交回同一张, 一条链不分叉; 其余照旧是重放。

// reuseGrace 用例里的宽限期。
const reuseGrace = 30 * time.Second

// withReuse 同一个存储, 架上开着宽限的判定。
func (e Env) withReuse(t *testing.T, grace time.Duration, key byte) Env {
	t.Helper()
	reuse, err := op.NewRefreshReuse(grace, bytes.Repeat([]byte{key}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.Store.Grants = op.NewGrants(e.Store.Records, op.WithRefreshReuse(reuse))
	return e
}

// refreshOnce 拿 token 续一次, 交回下一张的明文。
func (e Env) refreshOnce(ctx context.Context, token string) (string, error) {
	rt, err := e.Store.CheckRefresh(ctx, token, AcceptRefresh)
	if err != nil {
		return "", err
	}
	next, err := e.Store.NextRefreshToken(token)
	if err != nil {
		return "", err
	}
	return next, e.Store.SettleRefresh(ctx, rt, &op.RefreshToken{
		TokenHash: op.HashOpaque(next), FamilyID: rt.FamilyID, UserID: rt.UserID, ClientID: rt.ClientID, Scope: rt.Scope,
		ExpiresAt: time.Now().Add(time.Hour), AuthTime: rt.AuthTime, FamilyStartedAt: rt.FamilyStartedAt, Resource: rt.Resource,
	})
}

func (e Env) mustRefresh(t *testing.T, token, why string) string {
	t.Helper()
	next, err := e.refreshOnce(context.Background(), token)
	if err != nil {
		t.Fatalf("%s: %v", why, err)
	}
	return next
}

func (e Env) mustReplay(t *testing.T, token, why string) {
	t.Helper()
	if _, err := e.refreshOnce(context.Background(), token); !errors.Is(err, op.ErrRefreshReplayed) {
		t.Errorf("%s: %v, 期望 op.ErrRefreshReplayed", why, err)
	}
}

// replacedAgo 把用过的 token 改成 ago 之前换掉的 (存储没有改时刻的方法: 按同样的内容另登记一条链)。
func (e Env) replacedAgo(t *testing.T, name string, ago time.Duration) (old, next string) {
	t.Helper()
	ctx := context.Background()
	started, at := AuthTime, time.Now().Add(-ago)
	family := "f-" + name + e.Tag
	old = e.Tag + "-old-" + name
	next, err := e.Store.NextRefreshToken(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range []*op.RefreshToken{
		{TokenHash: op.HashOpaque(old), Revoked: true, ReplacedAt: &at},
		{TokenHash: op.HashOpaque(next)},
	} {
		rt.FamilyID, rt.UserID, rt.ClientID, rt.Scope = family, e.Users[0], e.Tag, "openid offline_access"
		rt.ExpiresAt, rt.FamilyStartedAt = time.Now().Add(time.Hour), &started
		if err := e.Store.InsertRefresh(ctx, rt); err != nil {
			t.Fatal(err)
		}
	}
	return old, next
}

func runReuse(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()
	later := func() time.Time { return time.Now().Add(time.Hour) }

	t.Run("宽限: 同一张同时来续几次, 拿到的是同一张, 之后谁续都行", func(t *testing.T) {
		e := newEnv(t).withReuse(t, reuseGrace, 1)
		token := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		for round := range 5 {
			got := make([]string, 8)
			errs := make([]error, len(got))
			var wg sync.WaitGroup
			for i := range got {
				wg.Go(func() { got[i], errs[i] = e.refreshOnce(ctx, token) })
			}
			wg.Wait()
			for i := range got {
				if errs[i] != nil || got[i] != got[0] {
					t.Fatalf("第 %d 轮: 第 %d 个得到 %v, 与第一个相同 = %v", round, i, errs[i], got[i] == got[0])
				}
			}
			token = got[0]
		}
		if !e.usable(t, token) {
			t.Error("最后交出去的那一张用不了")
		}
	})

	t.Run("宽限: 重试交回同一张, 不写库; 再来不顺延", func(t *testing.T) {
		e := newEnv(t).withReuse(t, reuseGrace, 1)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.mustRefresh(t, r1, "第一次")
		before, err := e.Store.FindRefresh(ctx, op.HashOpaque(r1))
		if err != nil {
			t.Fatal(err)
		}
		if again := e.mustRefresh(t, r1, "宽限内重试"); again != r2 {
			t.Error("宽限内重试交回了另一张: 一条链分叉成两条")
		}
		after, err := e.Store.FindRefresh(ctx, op.HashOpaque(r1))
		if err != nil || !after.ReplacedAt.Equal(*before.ReplacedAt) {
			t.Errorf("重试改了换掉的时刻: %v → %v (%v)", before.ReplacedAt, after.ReplacedAt, err)
		}
		if !e.usable(t, r2) {
			t.Error("重试之后, 交出去的那一张用不了")
		}
	})

	t.Run("宽限: 下一张被用过之后, 再来就是重放", func(t *testing.T) {
		e := newEnv(t).withReuse(t, reuseGrace, 1)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.mustRefresh(t, r1, "本人续")
		if stolen := e.mustRefresh(t, r1, "偷到旧令牌的人在宽限内来"); stolen != r2 {
			t.Fatal("偷到旧令牌的人拿到了另一张: 两边各续各的, 再也认不出来")
		}
		r3 := e.mustRefresh(t, r2, "一方续过")
		e.mustReplay(t, r1, "更早的那一张")
		if e.usable(t, r3) {
			t.Error("判出重放之后, 组里还有可用的")
		}
	})

	t.Run("宽限: 两边拿着同一张, 一方续过、另一方过了宽限再来, 认出重放", func(t *testing.T) {
		e := newEnv(t).withReuse(t, reuseGrace, 1)
		old, next := e.replacedAgo(t, "late", reuseGrace+time.Second)
		e.mustReplay(t, old, "过了宽限期")
		if e.usable(t, next) {
			t.Error("判出重放之后, 组里还有可用的")
		}
		// 对照: 还在宽限内的
		old, next = e.replacedAgo(t, "soon", reuseGrace/2)
		if got := e.mustRefresh(t, old, "还在宽限内"); got != next {
			t.Error("宽限内交回了另一张")
		}
	})

	t.Run("宽限: 没开时照旧是重放; 下一张不是算出来的也是", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.mustRefresh(t, r1, "第一次")
		e.mustReplay(t, r1, "没开宽限")
		if e.usable(t, r2) {
			t.Error("判出重放之后, 组里还有可用的")
		}
		// 换掉它的时候没开 (下一张是随机数), 随后才开; 或换了密钥
		r3 := e.InsertRefresh(t, "r3", "family3-"+e.Tag, later())
		r4 := e.mustRefresh(t, r3, "没开时续")
		e.withReuse(t, reuseGrace, 1).mustReplay(t, r3, "下一张是随机数")
		r5 := e.InsertRefresh(t, "r5", "family5-"+e.Tag, later())
		r6 := e.withReuse(t, reuseGrace, 1).mustRefresh(t, r5, "用第一把密钥续")
		e.withReuse(t, reuseGrace, 2).mustReplay(t, r5, "换了密钥")
		if e.usable(t, r4) || e.usable(t, r6) {
			t.Error("判出重放之后, 组里还有可用的")
		}
	})

	t.Run("宽限: 整组被作废之后不再交回; 核对不通过的照旧是重放", func(t *testing.T) {
		for name, end := range map[string]func(e Env, r1, r2 string) error{
			"客户端撤销": func(e Env, r1, _ string) error {
				_, _, err := e.Store.RevokeRefreshFamily(ctx, r1, AcceptRefresh, time.Now())
				return err
			},
			"整组吊销": func(e Env, _, _ string) error { _, err := e.Store.RevokeFamily(ctx, "family-"+e.Tag); return err },
			"撤销同意": func(e Env, _, _ string) error {
				_, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, "", time.Now())
				return err
			},
			"换了客户端": func(Env, string, string) error { return nil },
		} {
			e := newEnv(t).withReuse(t, reuseGrace, 1)
			r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
			r2 := e.mustRefresh(t, r1, "续一次")
			if err := end(e, r1, r2); err != nil {
				t.Fatal(err)
			}
			verify := AcceptRefresh
			if name == "换了客户端" {
				verify = func(*op.RefreshToken) error { return errVerifyRejected }
			}
			if _, err := e.Store.CheckRefresh(ctx, r1, verify); !errors.Is(err, op.ErrRefreshReplayed) {
				t.Errorf("%s: %v, 期望 op.ErrRefreshReplayed", name, err)
			}
			if e.usable(t, r2) {
				t.Errorf("%s: 组里还有可用的", name)
			}
		}
	})

	t.Run("宽限: 核对之后、落定之前下一张被用过或作废, 不交回", func(t *testing.T) {
		for name, meanwhile := range map[string]func(e Env, r2 string) error{
			"下一张被续过": func(e Env, r2 string) error { _, err := e.refreshOnce(ctx, r2); return err },
			"整组被作废": func(e Env, _ string) error {
				_, err := e.Store.ExpireFamily(ctx, "family-"+e.Tag, time.Now())
				return err
			},
		} {
			e := newEnv(t).withReuse(t, reuseGrace, 1)
			r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
			r2 := e.mustRefresh(t, r1, "续一次")
			rt, err := e.Store.CheckRefresh(ctx, r1, AcceptRefresh)
			if err != nil {
				t.Fatal(err)
			}
			if err := meanwhile(e, r2); err != nil {
				t.Fatal(err)
			}
			_, next := e.nextOf("x", rt.FamilyID)
			next.TokenHash = op.HashOpaque(r2)
			if err := e.Store.SettleRefresh(ctx, rt, next); !errors.Is(err, op.ErrRefreshReplayed) {
				t.Errorf("%s: %v, 期望 op.ErrRefreshReplayed", name, err)
			}
		}
	})

	t.Run("宽限: 没有组号的旧记录同样交回同一张", func(t *testing.T) {
		e := newEnv(t).withReuse(t, reuseGrace, 1)
		r1 := e.InsertRefresh(t, "r1", "", later())
		if a, b := e.mustRefresh(t, r1, "第一次"), e.mustRefresh(t, r1, "重试"); a != b {
			t.Error("交回了另一张")
		}
	})
}
