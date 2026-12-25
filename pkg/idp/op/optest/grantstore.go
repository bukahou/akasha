// Package optest 协议核心 (op) 的授权记录契约测试, 只给测试用。
//
// 测的是"判定 (op.Grants) + 存储"合起来的语义: 授权码一次性、重放作废整组、过期无效、
// 核对不通过不消费、并发时恰好一个成功 (grantstore.go); 作废旧的与登记新的是一个动作、
// 与重放和撤销同时发生时一张都不漏 (settle.go); 续期的重用宽限 (reuse.go)。
//
// 存储 (op.GrantRecords 与 op.PairwiseSubStore) 的任何实现都架上同一套判定跑同一组断言 (Run):
// 库里的测试用内存实现跑, akasha 外壳用它的数据库实现对着真实数据库跑。存储接口本身逐个方法的契约另在 store/storetest。
//
// 流程测试用内存实现, 不需要数据库; 它和数据库实现的语义只要差一点,
// 流程测试测到的就不是线上会发生的事。所以两边必须过同一组断言。
//
// 原子消费、重放判定、整族撤销的判据是"一条 UPDATE 命中几行", 那是数据库的
// 行为。数据库实现那一半因此跑两遍: 一遍用默认连接, 一遍让 RowsAffected 按匹配行数
// 计 —— 连接参数不同, 结果必须相同。
package optest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// Records 被测的存储 = 两个存储接口之和。
type Records interface {
	op.GrantRecords
	op.PairwiseSubStore
}

// Store 被测对象: 协议核心实际走的判定 (op.Grants: 核对、落定与 RevokeRefreshFamily)
// 架在被测存储上, 存储自己的方法 (InsertCode、ExpireGrant、RecordPairwiseSub 等) 直接可用。
type Store struct {
	*op.Grants
	Records
}

// ConsumeCode 核对并落定, 不签 refresh: 一次只消费的兑换。
func (s Store) ConsumeCode(ctx context.Context, code string, verify func(*op.AuthCode) error) (*op.AuthCode, error) {
	ac, err := s.CheckCode(ctx, code, verify)
	if err != nil {
		return nil, err
	}
	if err := s.SettleCode(ctx, ac, nil); err != nil {
		return nil, err
	}
	return ac, nil
}

// ConsumeRefresh 核对并落定, 不登记下一张。
func (s Store) ConsumeRefresh(ctx context.Context, token string, verify func(*op.RefreshToken) error) (*op.RefreshToken, error) {
	rt, err := s.CheckRefresh(ctx, token, verify)
	if err != nil {
		return nil, err
	}
	if err := s.SettleRefresh(ctx, rt, nil); err != nil {
		return nil, err
	}
	return rt, nil
}

// InsertRefresh 见 SeedRefresh。
func (s Store) InsertRefresh(ctx context.Context, rt *op.RefreshToken) error {
	return SeedRefresh(ctx, s.Records, rt)
}

// SeedRefresh 给用例登记一张 refresh (任意状态)。存储没有单独登记 refresh 的方法, 所以经一张用完即弃的授权码换进去;
// 那张授权码的 client_id 与用户同 rt, 一小时后过期。
func SeedRefresh(ctx context.Context, records op.GrantRecords, rt *op.RefreshToken) error {
	now := time.Now()
	code := &op.AuthCode{
		CodeHash: op.HashOpaque("seed-" + rt.TokenHash), ClientID: rt.ClientID, UserID: rt.UserID,
		RedirectURI: "https://app.example.test/cb", Scope: "openid", PKCEChallenge: "seed", ExpiresAt: now.Add(time.Hour), Resource: rt.Resource,
	}
	if err := records.InsertCode(ctx, code); err != nil {
		return fmt.Errorf("登记换 refresh 用的授权码: %w", err)
	}
	won, err := records.ExchangeCode(ctx, code.CodeHash, now, rt)
	if err == nil && !won {
		err = errors.New("刚登记的授权码没换成")
	}
	return err
}

// NewStore 把判定架到被测存储上。
func NewStore(records Records) Store {
	return Store{Grants: op.NewGrants(records), Records: records}
}

// Env 一个用例拿到的存储与它独有的标记。
// 标记就是这个用例写入的所有行的 client_id, 凭证明文也以它开头:
// 真实库可能是共用的开发库, 靠它隔离与清理。
type Env struct {
	Store Store
	Tag   string
	// Users 两个互不相同的用户编号, 由实现方给出 —— 编号的形状归应用 (整数、UUID 都行),
	// 用例只拿它们存取、比较, 不解释。Users[0] 是各用例的主角, Users[1] 是「别人」。
	Users [2]account.UserID
}

// AuthTime 契约用例登记的认证时刻 (整秒, 库里的列只存到秒)。
var AuthTime = time.Unix(1700000000, 0)

// NewEnv 为一个子测试造一套干净的环境。
type NewEnv func(t *testing.T) Env

// UniqueTag 本次运行独有的标记; client_id 列宽 64, 这里远低于它。
func UniqueTag(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

// InsertCode 登记一张未消费的授权码 (client_id 是本用例的标记), 返回它的明文。
func (e Env) InsertCode(t *testing.T, name string, expiresAt time.Time) (code string) {
	t.Helper()
	return e.InsertCodeWith(t, name, expiresAt, false)
}

// InsertCodeWith 同 InsertCode, consumed 为 true 时直接登记成已消费的状态。
func (e Env) InsertCodeWith(t *testing.T, name string, expiresAt time.Time, consumed bool) (code string) {
	t.Helper()
	code = e.Tag + "-code-" + name
	authTime := AuthTime
	if err := e.Store.InsertCode(context.Background(), &op.AuthCode{
		Consumed:      consumed,
		AuthTime:      &authTime,
		CodeHash:      op.HashOpaque(code),
		ClientID:      e.Tag,
		UserID:        e.Users[0],
		RedirectURI:   "https://app.example.test/cb",
		Scope:         "openid email",
		Nonce:         "nonce-" + name,
		PKCEChallenge: "challenge-" + name,
		ExpiresAt:     expiresAt,
	}); err != nil {
		t.Fatalf("插入授权码 %s 失败: %v", name, err)
	}
	return code
}

// InsertRefresh 登记一张未吊销的 refresh (属于 familyID 家族), 返回它的明文。
func (e Env) InsertRefresh(t *testing.T, name, familyID string, expiresAt time.Time) (token string) {
	t.Helper()
	return e.InsertRefreshWith(t, name, familyID, expiresAt, false)
}

// InsertRefreshWith 同 InsertRefresh, revoked 为 true 时直接登记成已吊销的状态。
func (e Env) InsertRefreshWith(t *testing.T, name, familyID string, expiresAt time.Time, revoked bool) (token string) {
	t.Helper()
	token = e.Tag + "-refresh-" + name
	authTime := AuthTime
	if err := e.Store.InsertRefresh(context.Background(), &op.RefreshToken{
		Revoked:         revoked,
		AuthTime:        &authTime,
		FamilyStartedAt: &authTime,
		TokenHash:       op.HashOpaque(token),
		FamilyID:        familyID,
		UserID:          e.Users[0],
		ClientID:        e.Tag,
		Scope:           "openid email",
		ExpiresAt:       expiresAt,
	}); err != nil {
		t.Fatalf("插入 refresh %s 失败: %v", name, err)
	}
	return token
}

// AcceptCode / AcceptRefresh 一律通过的核对。
func AcceptCode(*op.AuthCode) error        { return nil }
func AcceptRefresh(*op.RefreshToken) error { return nil }

// errVerifyRejected 核对不通过时返回的错误 (测试专用)。
var errVerifyRejected = errors.New("核对不通过")

// MustConsumeRefresh 断言这张 refresh 仍然可用 (并因此把它用掉)。
func (e Env) MustConsumeRefresh(t *testing.T, token, why string) {
	t.Helper()
	if _, err := e.Store.ConsumeRefresh(context.Background(), token, AcceptRefresh); err != nil {
		t.Errorf("%s: 应当仍可使用, 却返回 %v", why, err)
	}
}

// MustBeRevoked 断言这张 refresh 已被撤销: 再用它就是重放。
func (e Env) MustBeRevoked(t *testing.T, token, why string) {
	t.Helper()
	if _, err := e.Store.ConsumeRefresh(context.Background(), token, AcceptRefresh); !errors.Is(err, op.ErrRefreshReplayed) {
		t.Errorf("%s: 应当已被撤销 (再用即重放), 实际返回 %v", why, err)
	}
}

// Run 对 newEnv 造出的存储跑全部契约用例; 每个子测试调一次 newEnv, 拿一套干净的环境。
func Run(t *testing.T, newEnvOf NewEnv) {
	ctx := context.Background()
	newEnv := func(t *testing.T) Env {
		t.Helper()
		e := newEnvOf(t)
		checkUsers(t, e.Users)
		return e
	}
	later := func() time.Time { return time.Now().Add(time.Hour) }
	earlier := func() time.Time { return time.Now().Add(-time.Hour) }

	t.Run("授权码: 首次消费取回签发时的记录", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())

		ac, err := e.Store.ConsumeCode(ctx, code, AcceptCode)
		if err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		want := op.AuthCode{
			CodeHash: op.HashOpaque(code), ClientID: e.Tag, UserID: e.Users[0],
			RedirectURI: "https://app.example.test/cb", Scope: "openid email",
			Nonce: "nonce-a", PKCEChallenge: "challenge-a",
		}
		got := op.AuthCode{
			CodeHash: ac.CodeHash, ClientID: ac.ClientID, UserID: ac.UserID,
			RedirectURI: ac.RedirectURI, Scope: ac.Scope,
			Nonce: ac.Nonce, PKCEChallenge: ac.PKCEChallenge,
		}
		if got != want {
			t.Errorf("取回的记录与签发时不同\n  得到: %+v\n  期望: %+v", got, want)
		}
		if ac.AuthTime == nil || !ac.AuthTime.Equal(AuthTime) {
			t.Errorf("取回的认证时刻 = %v, 期望 %v", ac.AuthTime, AuthTime)
		}
	})

	t.Run("授权码: 正常消费不撤销任何 refresh", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later())

		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		e.MustConsumeRefresh(t, family, "同家族的 refresh")
	})

	t.Run("授权码: 第二次消费是重放, 撤销由它签发的整个家族", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		family1 := e.InsertRefresh(t, "f1", op.HashOpaque(code), later())
		family2 := e.InsertRefresh(t, "f2", op.HashOpaque(code), later())
		otherCode := e.InsertCode(t, "b", later())
		other := e.InsertRefresh(t, "o", op.HashOpaque(otherCode), later())

		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		_, err := e.Store.ConsumeCode(ctx, code, AcceptCode)
		if !errors.Is(err, op.ErrCodeReplayed) {
			t.Fatalf("第二次消费返回 %v, 期望 op.ErrCodeReplayed —— 一张授权码换出了第二套凭证", err)
		}
		e.MustBeRevoked(t, family1, "被重放的授权码签出的 refresh")
		e.MustBeRevoked(t, family2, "被重放的授权码签出的另一张 refresh")
		// 对照: 撤销只到本家族为止
		e.MustConsumeRefresh(t, other, "别的授权码签出的 refresh")
	})

	t.Run("授权码: 不存在与已过期都不是重放", func(t *testing.T) {
		e := newEnv(t)
		expired := e.InsertCode(t, "expired", earlier())
		family := e.InsertRefresh(t, "f", op.HashOpaque(expired), later())
		live := e.InsertCode(t, "live", later())

		if _, err := e.Store.ConsumeCode(ctx, e.Tag+"-never-issued", AcceptCode); !errors.Is(err, op.ErrCodeInvalid) {
			t.Errorf("不存在的授权码返回 %v, 期望 op.ErrCodeInvalid", err)
		}
		if _, err := e.Store.ConsumeCode(ctx, expired, AcceptCode); !errors.Is(err, op.ErrCodeInvalid) {
			t.Errorf("过期的授权码返回 %v, 期望 op.ErrCodeInvalid —— 过期是迟到的正常请求", err)
		}
		e.MustConsumeRefresh(t, family, "过期授权码同家族的 refresh (过期不该触发撤销)")
		// 对照: 没过期的照常可用
		if _, err := e.Store.ConsumeCode(ctx, live, AcceptCode); err != nil {
			t.Errorf("未过期的授权码被拒: %v", err)
		}
	})

	t.Run("授权码: 已过期的不经过核对", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "expired", earlier())
		called := false
		_, err := e.Store.ConsumeCode(ctx, code, func(*op.AuthCode) error { called = true; return errVerifyRejected })
		if !errors.Is(err, op.ErrCodeInvalid) {
			t.Fatalf("过期的授权码返回 %v, 期望 op.ErrCodeInvalid —— 过期先于核对定性", err)
		}
		if called {
			t.Error("过期的授权码仍被交给核对")
		}
	})

	t.Run("授权码: 核对期间被别的请求抢先消费, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later())
		_, err := e.Store.ConsumeCode(ctx, code, func(*op.AuthCode) error {
			// 另一个请求在核对与消费之间用掉了它 (走存储自己的原子标记)
			won, err := e.Store.ExchangeCode(ctx, op.HashOpaque(code), time.Now(), nil)
			if err == nil && !won {
				err = errors.New("装置不对: 抢先的那一次没能标上")
			}
			return err
		})
		if !errors.Is(err, op.ErrCodeReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrCodeReplayed —— 没标上就不能当成功", err)
		}
		e.MustBeRevoked(t, family, "它签出的 refresh")
	})

	t.Run("授权码: 核对拿到签发时的记录; 核对不通过时原样返回错误, 不消费", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later())

		var seen *op.AuthCode
		_, err := e.Store.ConsumeCode(ctx, code, func(ac *op.AuthCode) error { seen = ac; return errVerifyRejected })
		if !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过时返回 %v, 期望原样返回核对的错误", err)
		}
		if seen == nil || seen.ClientID != e.Tag || seen.PKCEChallenge != "challenge-a" || seen.RedirectURI != "https://app.example.test/cb" {
			t.Errorf("核对拿到的记录 = %+v, 期望签发时的那条", seen)
		}
		// 没被消费: 带对参数重试照常成功, 而不是被当成重放 (家族也没被撤销)
		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); err != nil {
			t.Fatalf("核对不通过之后的重试返回 %v, 期望成功", err)
		}
		e.MustConsumeRefresh(t, family, "同家族的 refresh")
	})

	t.Run("授权码: 已消费的再出现即重放, 不经过核对", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later())
		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		called := false
		_, err := e.Store.ConsumeCode(ctx, code, func(*op.AuthCode) error { called = true; return errVerifyRejected })
		if !errors.Is(err, op.ErrCodeReplayed) {
			t.Fatalf("重放返回 %v, 期望 op.ErrCodeReplayed —— 核对不通过不能掩盖重放", err)
		}
		if called {
			t.Error("重放的授权码仍被交给核对")
		}
		e.MustBeRevoked(t, family, "被重放的授权码签出的 refresh")
	})

	t.Run("授权码: 已消费又已过期的再出现仍是重放", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCodeWith(t, "a", earlier(), true)
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later())
		other := e.InsertRefresh(t, "o", "family-other-"+e.Tag, later())

		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); !errors.Is(err, op.ErrCodeReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrCodeReplayed —— 过期不改变它被用过两次这个事实", err)
		}
		e.MustBeRevoked(t, family, "它签出的 refresh")
		e.MustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("授权码: 并发消费恰好一个成功", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		if n := countSuccesses(8, func() error { _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); return err }); n != 1 {
			t.Errorf("8 个并发兑换中 %d 个成功, 期望恰好 1 个 —— 一次授权被用了多次", n)
		}
	})

	t.Run("授权码: 同一哈希不能登记两次", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later())
		err := e.Store.InsertCode(ctx, &op.AuthCode{
			CodeHash: op.HashOpaque(code), ClientID: e.Tag, UserID: e.Users[1],
			RedirectURI: "https://app.example.test/cb", Scope: "openid",
			PKCEChallenge: "x", ExpiresAt: later(),
		})
		if err == nil {
			t.Error("同一 code_hash 登记了两次 —— 后一条会让兑换取回错的用户")
		}
	})

	t.Run("refresh: 首次消费取回记录, 只作废它自己", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.InsertRefresh(t, "r2", "family-"+e.Tag, later())

		rt, err := e.Store.ConsumeRefresh(ctx, r1, AcceptRefresh)
		if err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		want := op.RefreshToken{TokenHash: op.HashOpaque(r1), FamilyID: "family-" + e.Tag, UserID: e.Users[0], ClientID: e.Tag, Scope: "openid email"}
		got := op.RefreshToken{TokenHash: rt.TokenHash, FamilyID: rt.FamilyID, UserID: rt.UserID, ClientID: rt.ClientID, Scope: rt.Scope}
		if got != want {
			t.Errorf("取回的记录不符\n  得到: %+v\n  期望: %+v", got, want)
		}
		if rt.AuthTime == nil || !rt.AuthTime.Equal(AuthTime) {
			t.Errorf("取回的认证时刻 = %v, 期望 %v", rt.AuthTime, AuthTime)
		}
		if rt.FamilyStartedAt == nil || !rt.FamilyStartedAt.Equal(AuthTime) {
			t.Errorf("取回的链起点 = %v, 期望 %v", rt.FamilyStartedAt, AuthTime)
		}
		e.MustConsumeRefresh(t, r2, "同家族的另一张 (正常滚动不连坐)")
	})

	t.Run("refresh: 再次使用是重放, 撤销整个家族", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-a-"+e.Tag, later())
		r2 := e.InsertRefresh(t, "r2", "family-a-"+e.Tag, later())
		other := e.InsertRefresh(t, "o", "family-b-"+e.Tag, later())

		if _, err := e.Store.ConsumeRefresh(ctx, r1, AcceptRefresh); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, r1, AcceptRefresh); !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("再次使用返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		e.MustBeRevoked(t, r2, "同家族的另一张")
		e.MustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("refresh: 不存在与已过期都不是重放", func(t *testing.T) {
		e := newEnv(t)
		expired := e.InsertRefresh(t, "expired", "family-"+e.Tag, earlier())
		live := e.InsertRefresh(t, "live", "family-"+e.Tag, later())

		if _, err := e.Store.ConsumeRefresh(ctx, e.Tag+"-never-issued", AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("不存在的 refresh 返回 %v, 期望 op.ErrRefreshInvalid", err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, expired, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("过期的 refresh 返回 %v, 期望 op.ErrRefreshInvalid", err)
		}
		e.MustConsumeRefresh(t, live, "过期那张同家族的 (过期不该触发撤销)")
	})

	t.Run("refresh: 已过期的不经过核对", func(t *testing.T) {
		e := newEnv(t)
		expired := e.InsertRefresh(t, "expired", "family-"+e.Tag, earlier())
		called := false
		_, err := e.Store.ConsumeRefresh(ctx, expired, func(*op.RefreshToken) error { called = true; return errVerifyRejected })
		if !errors.Is(err, op.ErrRefreshInvalid) {
			t.Fatalf("过期的 refresh 返回 %v, 期望 op.ErrRefreshInvalid", err)
		}
		if called {
			t.Error("过期的 refresh 仍被交给核对")
		}
	})

	t.Run("refresh: 核对期间被别的请求抢先吊销, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.InsertRefresh(t, "r2", "family-"+e.Tag, later())
		_, err := e.Store.ConsumeRefresh(ctx, r1, func(*op.RefreshToken) error {
			won, err := e.Store.RotateRefresh(ctx, op.HashOpaque(r1), time.Now(), nil)
			if err == nil && !won {
				err = errors.New("装置不对: 抢先的那一次没能标上")
			}
			return err
		})
		if !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		e.MustBeRevoked(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 核对不通过时原样返回错误, 不吊销", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.InsertRefresh(t, "r2", "family-"+e.Tag, later())

		var seen *op.RefreshToken
		_, err := e.Store.ConsumeRefresh(ctx, r1, func(rt *op.RefreshToken) error { seen = rt; return errVerifyRejected })
		if !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过时返回 %v, 期望原样返回核对的错误", err)
		}
		if seen == nil || seen.FamilyID != "family-"+e.Tag || seen.ClientID != e.Tag {
			t.Errorf("核对拿到的记录 = %+v, 期望签发时的那条", seen)
		}
		e.MustConsumeRefresh(t, r1, "核对不通过之后的重试")
		e.MustConsumeRefresh(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 已吊销的再出现即重放, 不经过核对", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later())
		r2 := e.InsertRefresh(t, "r2", "family-"+e.Tag, later())
		e.MustConsumeRefresh(t, r1, "首次")
		called := false
		_, err := e.Store.ConsumeRefresh(ctx, r1, func(*op.RefreshToken) error { called = true; return errVerifyRejected })
		if !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("重放返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		if called {
			t.Error("重放的 refresh 仍被交给核对")
		}
		e.MustBeRevoked(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 已吊销又已过期的再出现仍是重放", func(t *testing.T) {
		e := newEnv(t)
		old := e.InsertRefreshWith(t, "old", "family-a-"+e.Tag, earlier(), true)
		live := e.InsertRefresh(t, "live", "family-a-"+e.Tag, later())
		other := e.InsertRefresh(t, "o", "family-b-"+e.Tag, later())

		if _, err := e.Store.ConsumeRefresh(ctx, old, AcceptRefresh); !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		e.MustBeRevoked(t, live, "同家族仍有效的那张")
		e.MustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("refresh: 并发消费恰好一个成功", func(t *testing.T) {
		e := newEnv(t)
		r := e.InsertRefresh(t, "r", "family-"+e.Tag, later())
		if n := countSuccesses(8, func() error { _, err := e.Store.ConsumeRefresh(ctx, r, AcceptRefresh); return err }); n != 1 {
			t.Errorf("8 个并发刷新中 %d 个成功, 期望恰好 1 个", n)
		}
	})

	// 家族标识为空的行不属于任何家族: 它的重放只作废它自己,
	// 不能变成"撤销所有家族标识为空的行"。
	t.Run("refresh: 空家族标识的重放不波及别的行", func(t *testing.T) {
		e := newEnv(t)
		a := e.InsertRefresh(t, "a", "", later())
		b := e.InsertRefresh(t, "b", "", later())

		if _, err := e.Store.ConsumeRefresh(ctx, a, AcceptRefresh); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, a, AcceptRefresh); !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("再次使用返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		e.MustConsumeRefresh(t, b, "另一张家族标识为空的 refresh")
	})

	t.Run("pairwise: 登记后可反查, 重复登记不报错且后登记的为准, 查不到返回空", func(t *testing.T) {
		e := newEnv(t)
		const sub = "0000000000000000000000000000000000000000000000000000000000000001"
		for i := range 2 {
			if err := e.Store.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[1]); err != nil {
				t.Fatalf("第 %d 次登记失败: %v", i+1, err)
			}
		}
		if got, err := e.Store.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != e.Users[1] {
			t.Errorf("反查得到 (%q, %v), 期望 (%q, nil)", got, err, e.Users[1])
		}
		if err := e.Store.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[0]); err != nil {
			t.Fatalf("换了用户再登记失败: %v", err)
		}
		if got, err := e.Store.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != e.Users[0] {
			t.Errorf("换了用户再登记之后反查得到 (%q, %v), 期望后登记的 (%q, nil)", got, err, e.Users[0])
		}
		if got, err := e.Store.LookupPairwiseSub(ctx, e.Tag, "never-recorded"); err != nil || got != "" {
			t.Errorf("查不到时得到 (%q, %v), 期望 (\"\", nil)", got, err)
		}
	})

	t.Run("资源: 授权码与 refresh 记下的资源原样取回", func(t *testing.T) {
		e := newEnv(t)
		const res = "https://api.example.test/mcp"
		code := e.Tag + "-code-res"
		if err := e.Store.InsertCode(ctx, &op.AuthCode{
			CodeHash: op.HashOpaque(code), ClientID: e.Tag, UserID: e.Users[0], RedirectURI: "https://app.example.test/cb",
			Scope: "api.read", PKCEChallenge: "c", ExpiresAt: later(), Resource: res,
		}); err != nil {
			t.Fatal(err)
		}
		ac, err := e.Store.ConsumeCode(ctx, code, func(ac *op.AuthCode) error {
			if ac.Resource != res {
				return fmt.Errorf("核对拿到的资源 = %q", ac.Resource)
			}
			return nil
		})
		if err != nil || ac.Resource != res {
			t.Fatalf("消费授权码: %v, 资源 = %q", err, ResourceOf(ac))
		}
		token := e.Tag + "-refresh-res"
		started := AuthTime
		if err := e.Store.InsertRefresh(ctx, &op.RefreshToken{
			TokenHash: op.HashOpaque(token), FamilyID: "f-res", UserID: e.Users[0], ClientID: e.Tag,
			Scope: "api.read", ExpiresAt: later(), FamilyStartedAt: &started, Resource: res,
		}); err != nil {
			t.Fatal(err)
		}
		rt, err := e.Store.ConsumeRefresh(ctx, token, AcceptRefresh)
		if err != nil || rt.Resource != res {
			t.Fatalf("消费 refresh: %v, 资源 = %+v", err, rt)
		}
		// 对照: 不带资源的记录取回空串
		plain, err := e.Store.ConsumeCode(ctx, e.InsertCode(t, "plain", later()), AcceptCode)
		if err != nil || plain.Resource != "" {
			t.Errorf("普通登录的授权码: %v, 资源 = %q", err, ResourceOf(plain))
		}
	})

	t.Run("撤销同意: (用户, client, 资源) 的 refresh 与未兑换的授权码过期, 不算重放, 别的不动", func(t *testing.T) {
		e := newEnv(t)
		const res = "https://api.example.test/mcp"
		started := AuthTime
		insertR := func(name string, userID account.UserID, resource string) string {
			token := e.Tag + "-refresh-" + name
			if err := e.Store.InsertRefresh(ctx, &op.RefreshToken{
				TokenHash: op.HashOpaque(token), FamilyID: "f-" + name, UserID: userID, ClientID: e.Tag,
				ExpiresAt: later(), FamilyStartedAt: &started, Resource: resource,
			}); err != nil {
				t.Fatal(err)
			}
			return token
		}
		target := insertR("target", e.Users[0], res)
		login := insertR("login", e.Users[0], "")
		otherUser := insertR("other-user", e.Users[1], res)
		code := e.Tag + "-code-target"
		if err := e.Store.InsertCode(ctx, &op.AuthCode{
			CodeHash: op.HashOpaque(code), ClientID: e.Tag, UserID: e.Users[0], RedirectURI: "https://app.example.test/cb",
			PKCEChallenge: "c", ExpiresAt: later(), Resource: res,
		}); err != nil {
			t.Fatal(err)
		}

		n, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, res, time.Now())
		if err != nil || n != 1 {
			t.Fatalf("作废了 %d 条 refresh (%v), 期望 1", n, err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, target, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("作废的 refresh 再用: %v, 期望 op.ErrRefreshInvalid (不是重放)", err)
		}
		if _, err := e.Store.ConsumeCode(ctx, code, AcceptCode); !errors.Is(err, op.ErrCodeInvalid) {
			t.Errorf("作废的授权码再用: %v, 期望 op.ErrCodeInvalid", err)
		}
		e.MustConsumeRefresh(t, login, "同一人同一 client 的登录 refresh")
		e.MustConsumeRefresh(t, otherUser, "别人的 refresh")
		// 再撤一次: 没有可作废的
		if n, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, res, time.Now()); err != nil || n != 0 {
			t.Errorf("再撤一次作废了 %d 条 (%v)", n, err)
		}
		// 资源为空串: 作废登录的授权
		fresh := insertR("login-2", e.Users[0], "")
		if n, err := e.Store.ExpireGrant(ctx, e.Users[0], e.Tag, "", time.Now()); err != nil || n != 1 {
			t.Errorf("作废登录授权: %d 条 (%v), 期望 1", n, err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, fresh, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("作废的登录 refresh 再用: %v", err)
		}
	})

	t.Run("撤销接口: 核对归属后作废整个家族 (含已滚动掉的那张交来的情况), 不算重放", func(t *testing.T) {
		e := newEnv(t)
		old := e.InsertRefreshWith(t, "old", "fam", later(), true) // 已滚动掉
		current := e.InsertRefresh(t, "cur", "fam", later())
		other := e.InsertRefresh(t, "other", "fam-other", later())

		if _, _, err := e.Store.RevokeRefreshFamily(ctx, old, func(*op.RefreshToken) error { return errVerifyRejected }); !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过: %v", err)
		}
		e.MustConsumeRefresh(t, current, "核对不通过时同家族的 refresh")
		next := e.InsertRefresh(t, "next", "fam", later())

		rt, n, err := e.Store.RevokeRefreshFamily(ctx, old, AcceptRefresh)
		if err != nil || n != 1 || rt == nil || rt.FamilyID != "fam" {
			t.Fatalf("撤销: %+v, %d 条 (%v), 期望作废家族里仍有效的 1 条", rt, n, err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, next, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("作废后再用: %v, 期望 op.ErrRefreshInvalid (不是重放)", err)
		}
		e.MustConsumeRefresh(t, other, "别的家族")
		if _, _, err := e.Store.RevokeRefreshFamily(ctx, e.Tag+"-never", AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("查不到: %v", err)
		}
	})

	// 没有家族标识的旧记录: 撤销接口只作废它自己, 不能变成"作废所有没有家族标识的行"。
	t.Run("撤销接口: 空家族标识的只作废它自己", func(t *testing.T) {
		e := newEnv(t)
		a := e.InsertRefresh(t, "a", "", later())
		b := e.InsertRefresh(t, "b", "", later())

		rt, n, err := e.Store.RevokeRefreshFamily(ctx, a, AcceptRefresh)
		if err != nil || n != 1 || rt == nil || rt.TokenHash != op.HashOpaque(a) {
			t.Fatalf("撤销: %+v, %d 条 (%v), 期望只作废交来的这 1 条", rt, n, err)
		}
		if _, err := e.Store.ConsumeRefresh(ctx, a, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
			t.Errorf("作废后再用: %v, 期望 op.ErrRefreshInvalid (不是重放)", err)
		}
		e.MustConsumeRefresh(t, b, "另一张家族标识为空的 refresh")
	})

	runSettle(t, newEnv)
	runReuse(t, newEnv)
}

// ResourceOf 授权码记下的资源; 记录为 nil 时返回 "<nil>" (失败提示用)。
func ResourceOf(ac *op.AuthCode) string {
	if ac == nil {
		return "<nil>"
	}
	return ac.Resource
}

// countSuccesses 让 n 个 goroutine 同时调用 call, 返回成功 (nil) 的次数。
func countSuccesses(n int, call func() error) int {
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // 尽量让它们真的同时冲进去
			errs[i] = call()
		}()
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	return ok
}

// checkUsers Env.Users 两个都给了且互不相同 (否则「别人的不动」一类的对照失效)。
func checkUsers(t *testing.T, users [2]account.UserID) {
	t.Helper()
	if users[0] == "" || users[1] == "" {
		t.Fatal("Env.Users 为空: 两个用户编号都要由实现方给出")
	}
	if users[0] == users[1] {
		t.Fatalf("Env.Users 里有重复的编号 %q", users[0])
	}
}
