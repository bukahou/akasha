package optest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/op"
)

// 落定 (作废旧的 + 登记新的) 的契约。

// raceRounds 每种「同时发生」跑多少轮: 两边错开的时间每轮不同, 让撤销落在另一边的不同位置上。
const raceRounds = 30

// nextOf 由 family 续出的下一张 (明文是 name) 的记录。
func (e Env) nextOf(name, familyID string) (token string, rt *op.RefreshToken) {
	token = e.Tag + "-next-" + name
	started := AuthTime
	return token, &op.RefreshToken{TokenHash: op.HashOpaque(token), FamilyID: familyID, UserID: e.Users[0], ClientID: e.Tag,
		Scope: "openid offline_access", ExpiresAt: time.Now().Add(time.Hour), FamilyStartedAt: &started}
}

// usable 这张 refresh 现在能不能用 (只看, 不用掉它)。
func (e Env) usable(t *testing.T, token string) bool {
	t.Helper()
	rt, err := e.Store.FindRefresh(context.Background(), op.HashOpaque(token))
	if err != nil {
		t.Fatal(err)
	}
	return rt != nil && !rt.Revoked && rt.ExpiresAt.After(time.Now())
}

func runSettle(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()
	later := func() time.Time { return time.Now().Add(time.Hour) }

	t.Run("落定: 登记新的那一步失败时, 旧的仍可用", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		taken := e.InsertRefresh(t, "taken", "other-"+e.Tag, later())
		// 哈希已被占用的那一张登记不进去
		_, dup := e.nextOf("dup", "family-"+e.Tag)
		dup.TokenHash = op.HashOpaque(taken)

		ac, err := e.Store.CheckCode(ctx, code, AcceptCode)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Store.SettleCode(ctx, ac, dup); err == nil || errors.Is(err, op.ErrCodeReplayed) || errors.Is(err, op.ErrCodeInvalid) {
			t.Fatalf("兑换时登记不进去: %v, 期望存储的错误", err)
		}
		rt, err := e.Store.CheckRefresh(ctx, r1, AcceptRefresh)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Store.SettleRefresh(ctx, rt, dup); err == nil || errors.Is(err, op.ErrRefreshReplayed) || errors.Is(err, op.ErrRefreshInvalid) {
			t.Fatalf("续期时登记不进去: %v, 期望存储的错误", err)
		}
		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); err != nil {
			t.Errorf("失败之后拿同一张授权码重试: %v", err)
		}
		e.MustConsumeRefresh(t, r1, "失败之后拿同一张 refresh 重试")
		e.MustConsumeRefresh(t, taken, "占着那个哈希的 refresh")
	})

	t.Run("落定: 换到的那一张登记在同一组里, 旧的记下换掉的时刻", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		ac, err := e.Store.CheckCode(ctx, code, AcceptCode)
		if err != nil {
			t.Fatal(err)
		}
		r1, first := e.nextOf("1", ac.CodeHash)
		if err := e.Store.SettleCode(ctx, ac, first); err != nil {
			t.Fatal(err)
		}
		rt, err := e.Store.CheckRefresh(ctx, r1, AcceptRefresh)
		if err != nil || rt.FamilyID != ac.CodeHash {
			t.Fatalf("兑换签出的第一张: %+v (%v)", rt, err)
		}
		before := time.Now().Truncate(time.Second)
		r2, second := e.nextOf("2", ac.CodeHash)
		if err := e.Store.SettleRefresh(ctx, rt, second); err != nil {
			t.Fatal(err)
		}
		old, err := e.Store.FindRefresh(ctx, op.HashOpaque(r1))
		if err != nil || !old.Revoked || old.ReplacedAt == nil || old.ReplacedAt.Before(before) || old.ReplacedAt.After(time.Now()) {
			t.Errorf("换掉的那一张: %+v (%v), 期望已吊销、记下换掉的时刻", old, err)
		}
		if !e.usable(t, r2) {
			t.Error("换到的那一张用不了")
		}
	})

	t.Run("作废写 EndedAt: 钟慢的一方拿着更早的「现在」来兑换、续期, 也写不成", func(t *testing.T) {
		later, slow := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
		for name, end := range map[string]func(e Env, token string) error{
			"ExpireGrant": func(e Env, _ string) error {
				_, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, "", op.EndedAt)
				return err
			},
			"ExpireFamily": func(e Env, _ string) error {
				_, err := e.Store.ExpireFamily(ctx, "ended-"+e.Tag, op.EndedAt)
				return err
			},
			"ExpireRefresh": func(e Env, token string) error {
				_, err := e.Store.ExpireRefresh(ctx, op.HashOpaque(token), op.EndedAt)
				return err
			},
		} {
			e := newEnv(t)
			code, token := e.InsertCode(t, "ended-"+name, later), e.InsertRefresh(t, "ended-"+name, "ended-"+e.Tag, later)
			if err := end(e, token); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if won, err := e.Store.RotateRefresh(ctx, op.HashOpaque(token), slow, nil); err != nil || won {
				t.Errorf("%s 之后续期: %v (%v), 期望没换上", name, won, err)
			}
			if name != "ExpireGrant" {
				continue // 另两个只管 refresh
			}
			if won, err := e.Store.ExchangeCode(ctx, op.HashOpaque(code), slow, nil); err != nil || won {
				t.Errorf("%s 之后兑换: %v (%v), 期望没标上", name, won, err)
			}
		}
	})

	// 撤销写 EndedAt, 与库里的调用相同。写「现在」的话, 途中那一边取的「现在」要是还在前一秒, 会当它没过期
	races := map[string]struct {
		code bool // 途中的是兑换 (否则是续期)
		// against 同时发生的另一件事; 做完之后组里不该再有可用的
		against func(e Env, credential string) error
	}{
		"同一张授权码同时交两次": {true, func(e Env, code string) error {
			_, err := e.Store.ConsumeCode(ctx, code, AcceptCode)
			return ignore(err, op.ErrCodeReplayed)
		}},
		"同一张 refresh 同时交两次": {false, func(e Env, token string) error {
			_, err := e.Store.ConsumeRefresh(ctx, token, AcceptRefresh)
			return ignore(err, op.ErrRefreshReplayed)
		}},
		"续期撞上客户端撤销": {false, func(e Env, token string) error {
			_, _, err := e.Store.RevokeRefreshFamily(ctx, token, AcceptRefresh)
			return err
		}},
		"续期撞上用户撤销同意": {false, func(e Env, _ string) error {
			_, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, "", op.EndedAt)
			return err
		}},
		"兑换撞上用户撤销同意": {true, func(e Env, _ string) error {
			_, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, "", op.EndedAt)
			return err
		}},
	}
	for name, race := range races {
		t.Run("落定: "+name+", 之后组里没有可用的", func(t *testing.T) {
			e := newEnv(t)
			settled, leaked := 0, 0
			for i := range raceRounds {
				id := fmt.Sprintf("race-%d", i)
				credential := e.credential(t, race.code, id)
				next, record := e.nextOf(id, e.familyOf(race.code, credential))
				var (
					wg                    sync.WaitGroup
					settleErr, againstErr error
				)
				wg.Go(func() { settleErr = e.settle(ctx, race.code, credential, record) })
				wg.Go(func() {
					time.Sleep(time.Duration(i%10) * 300 * time.Microsecond)
					againstErr = race.against(e, credential)
				})
				wg.Wait()
				if againstErr != nil {
					t.Errorf("第 %d 轮, 另一边: %v", i, againstErr)
				}
				if settleErr == nil {
					settled++
				} else if err := ignore(settleErr, op.ErrCodeReplayed, op.ErrCodeInvalid, op.ErrRefreshReplayed, op.ErrRefreshInvalid); err != nil {
					t.Errorf("第 %d 轮, 落定: %v", i, err)
				}
				if e.usable(t, next) {
					leaked++
				}
			}
			t.Logf("%d 轮里换成了 %d 轮", raceRounds, settled)
			if leaked != 0 {
				t.Errorf("%d 轮里有 %d 轮, 途中换出来的 refresh 没被作废, 之后能一直续下去", raceRounds, leaked)
			}
		})
	}
}

// credential 一张可用的授权码或 refresh。
func (e Env) credential(t *testing.T, code bool, id string) string {
	t.Helper()
	if code {
		return e.InsertCode(t, id, time.Now().Add(time.Hour))
	}
	return e.InsertRefresh(t, id, "family-"+id+e.Tag, time.Now().Add(time.Hour))
}

func (e Env) familyOf(code bool, credential string) string {
	if code {
		return op.HashOpaque(credential)
	}
	rt, err := e.Store.FindRefresh(context.Background(), op.HashOpaque(credential))
	if err != nil || rt == nil {
		return ""
	}
	return rt.FamilyID
}

// settle 核对并落定, 换出 next。
func (e Env) settle(ctx context.Context, code bool, credential string, next *op.RefreshToken) error {
	if code {
		ac, err := e.Store.CheckCode(ctx, credential, AcceptCode)
		if err != nil {
			return err
		}
		return e.Store.SettleCode(ctx, ac, next)
	}
	rt, err := e.Store.CheckRefresh(ctx, credential, AcceptRefresh)
	if err != nil {
		return err
	}
	return e.Store.SettleRefresh(ctx, rt, next)
}

// ignore err 是 expected 里的某一个时返回 nil。
func ignore(err error, expected ...error) error {
	for _, want := range expected {
		if errors.Is(err, want) {
			return nil
		}
	}
	return err
}
