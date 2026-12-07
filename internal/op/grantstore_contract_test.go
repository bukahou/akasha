package op

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// 授权记录存储的契约: 内存实现与 Repository (真实数据库) 跑同一组测试。
//
// 流程测试用内存实现, 不需要数据库; 它和 Repository 的语义只要差一点,
// 流程测试测到的就不是线上会发生的事。所以两边必须过同一组断言。
//
// 原子消费、重放判定、整族撤销的判据是"一条 UPDATE 命中几行", 那是数据库的
// 行为。真实库那一半因此跑两遍: 一遍用默认连接, 一遍让 RowsAffected 按匹配行数
// 计 (见 storagetest.OpenCountingMatchedRows) —— 连接参数不同, 结果必须相同。

// grantStoreUnderTest 被测对象要提供的全部能力 = 两个存储接口之和。
type grantStoreUnderTest interface {
	GrantStore
	PairwiseSubStore
}

// contractEnv 一个用例拿到的存储与它独有的标记。
// 标记就是这个用例写入的所有行的 client_id, 凭证明文也以它开头:
// 真实库可能是共用的开发库, 靠它隔离与清理。
type contractEnv struct {
	store grantStoreUnderTest
	tag   string
}

// contractAuthTime 契约用例登记的认证时刻 (整秒, 库里的列只存到秒)。
var contractAuthTime = time.Unix(1700000000, 0)

// newContractEnv 为一个子测试造一套干净的环境。
type newContractEnv func(t *testing.T) contractEnv

func TestGrantStoreContract_Memory(t *testing.T) {
	runGrantStoreContract(t, func(*testing.T) contractEnv {
		return contractEnv{store: newMemGrantStore(), tag: uniqueTag("mem")}
	})
}

func TestGrantStoreContract_Database(t *testing.T) {
	runGrantStoreContract(t, repositoryEnv(storagetest.Open(t)))
}

func TestGrantStoreContract_DatabaseCountingMatchedRows(t *testing.T) {
	runGrantStoreContract(t, repositoryEnv(storagetest.OpenCountingMatchedRows(t)))
}

func repositoryEnv(db *gorm.DB) newContractEnv {
	return func(t *testing.T) contractEnv {
		tag := uniqueTag("contract")
		t.Cleanup(func() { deleteTaggedRows(t, db, tag) })
		return contractEnv{store: NewRepository(db), tag: tag}
	}
}

// deleteTaggedRows 删掉一个用例写入的全部行 (三张表都以 client_id 打标记)。
func deleteTaggedRows(t *testing.T, db *gorm.DB, tag string) {
	t.Helper()
	for _, model := range []any{&AuthCode{}, &RefreshToken{}, &PairwiseSubRecord{}} {
		if err := db.Where("client_id = ?", tag).Delete(model).Error; err != nil {
			t.Errorf("清理测试数据失败 (%T): %v", model, err)
		}
	}
}

// uniqueTag 本次运行独有的标记; client_id 列宽 64, 这里远低于它。
func uniqueTag(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

func (e contractEnv) insertCode(t *testing.T, name string, expiresAt time.Time) (code string) {
	t.Helper()
	return e.insertCodeWith(t, name, expiresAt, false)
}

// insertCodeWith 同 insertCode, consumed 为 true 时直接登记成已消费的状态。
func (e contractEnv) insertCodeWith(t *testing.T, name string, expiresAt time.Time, consumed bool) (code string) {
	t.Helper()
	code = e.tag + "-code-" + name
	authTime := contractAuthTime
	if err := e.store.InsertCode(context.Background(), &AuthCode{
		Consumed:      consumed,
		AuthTime:      &authTime,
		CodeHash:      hashOpaque(code),
		ClientID:      e.tag,
		UserID:        7,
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

func (e contractEnv) insertRefresh(t *testing.T, name, familyID string, expiresAt time.Time) (token string) {
	t.Helper()
	return e.insertRefreshWith(t, name, familyID, expiresAt, false)
}

// insertRefreshWith 同 insertRefresh, revoked 为 true 时直接登记成已吊销的状态。
func (e contractEnv) insertRefreshWith(t *testing.T, name, familyID string, expiresAt time.Time, revoked bool) (token string) {
	t.Helper()
	token = e.tag + "-refresh-" + name
	authTime := contractAuthTime
	if err := e.store.InsertRefresh(context.Background(), &RefreshToken{
		Revoked:         revoked,
		AuthTime:        &authTime,
		FamilyStartedAt: &authTime,
		TokenHash:       hashOpaque(token),
		FamilyID:        familyID,
		UserID:          7,
		ClientID:        e.tag,
		Scope:           "openid email",
		ExpiresAt:       expiresAt,
	}); err != nil {
		t.Fatalf("插入 refresh %s 失败: %v", name, err)
	}
	return token
}

// acceptCode / acceptRefresh 一律通过的核对。
func acceptCode(*AuthCode) error        { return nil }
func acceptRefresh(*RefreshToken) error { return nil }

// errVerifyRejected 核对不通过时返回的错误 (测试专用)。
var errVerifyRejected = errors.New("核对不通过")

// mustConsumeRefresh 断言这张 refresh 仍然可用 (并因此把它用掉)。
func (e contractEnv) mustConsumeRefresh(t *testing.T, token, why string) {
	t.Helper()
	if _, err := e.store.ConsumeRefresh(context.Background(), token, acceptRefresh); err != nil {
		t.Errorf("%s: 应当仍可使用, 却返回 %v", why, err)
	}
}

// mustBeRevoked 断言这张 refresh 已被撤销: 再用它就是重放。
func (e contractEnv) mustBeRevoked(t *testing.T, token, why string) {
	t.Helper()
	if _, err := e.store.ConsumeRefresh(context.Background(), token, acceptRefresh); !errors.Is(err, ErrRefreshReplayed) {
		t.Errorf("%s: 应当已被撤销 (再用即重放), 实际返回 %v", why, err)
	}
}

func runGrantStoreContract(t *testing.T, newEnv newContractEnv) {
	ctx := context.Background()
	later := func() time.Time { return time.Now().Add(time.Hour) }
	earlier := func() time.Time { return time.Now().Add(-time.Hour) }

	t.Run("授权码: 首次消费取回签发时的记录", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())

		ac, err := e.store.ConsumeCode(ctx, code, acceptCode)
		if err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		want := AuthCode{
			CodeHash: hashOpaque(code), ClientID: e.tag, UserID: 7,
			RedirectURI: "https://app.example.test/cb", Scope: "openid email",
			Nonce: "nonce-a", PKCEChallenge: "challenge-a",
		}
		got := AuthCode{
			CodeHash: ac.CodeHash, ClientID: ac.ClientID, UserID: ac.UserID,
			RedirectURI: ac.RedirectURI, Scope: ac.Scope,
			Nonce: ac.Nonce, PKCEChallenge: ac.PKCEChallenge,
		}
		if got != want {
			t.Errorf("取回的记录与签发时不同\n  得到: %+v\n  期望: %+v", got, want)
		}
		if ac.AuthTime == nil || !ac.AuthTime.Equal(contractAuthTime) {
			t.Errorf("取回的认证时刻 = %v, 期望 %v", ac.AuthTime, contractAuthTime)
		}
	})

	t.Run("授权码: 正常消费不撤销任何 refresh", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		family := e.insertRefresh(t, "f", hashOpaque(code), later())

		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		e.mustConsumeRefresh(t, family, "同家族的 refresh")
	})

	t.Run("授权码: 第二次消费是重放, 撤销由它签发的整个家族", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		family1 := e.insertRefresh(t, "f1", hashOpaque(code), later())
		family2 := e.insertRefresh(t, "f2", hashOpaque(code), later())
		otherCode := e.insertCode(t, "b", later())
		other := e.insertRefresh(t, "o", hashOpaque(otherCode), later())

		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		_, err := e.store.ConsumeCode(ctx, code, acceptCode)
		if !errors.Is(err, ErrCodeReplayed) {
			t.Fatalf("第二次消费返回 %v, 期望 ErrCodeReplayed —— 一张授权码换出了第二套凭证", err)
		}
		e.mustBeRevoked(t, family1, "被重放的授权码签出的 refresh")
		e.mustBeRevoked(t, family2, "被重放的授权码签出的另一张 refresh")
		// 对照: 撤销只到本家族为止
		e.mustConsumeRefresh(t, other, "别的授权码签出的 refresh")
	})

	t.Run("授权码: 不存在与已过期都不是重放", func(t *testing.T) {
		e := newEnv(t)
		expired := e.insertCode(t, "expired", earlier())
		family := e.insertRefresh(t, "f", hashOpaque(expired), later())
		live := e.insertCode(t, "live", later())

		if _, err := e.store.ConsumeCode(ctx, e.tag+"-never-issued", acceptCode); !errors.Is(err, ErrCodeInvalid) {
			t.Errorf("不存在的授权码返回 %v, 期望 ErrCodeInvalid", err)
		}
		if _, err := e.store.ConsumeCode(ctx, expired, acceptCode); !errors.Is(err, ErrCodeInvalid) {
			t.Errorf("过期的授权码返回 %v, 期望 ErrCodeInvalid —— 过期是迟到的正常请求", err)
		}
		e.mustConsumeRefresh(t, family, "过期授权码同家族的 refresh (过期不该触发撤销)")
		// 对照: 没过期的照常可用
		if _, err := e.store.ConsumeCode(ctx, live, acceptCode); err != nil {
			t.Errorf("未过期的授权码被拒: %v", err)
		}
	})

	t.Run("授权码: 核对拿到签发时的记录; 核对不通过时原样返回错误, 不消费", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		family := e.insertRefresh(t, "f", hashOpaque(code), later())

		var seen *AuthCode
		_, err := e.store.ConsumeCode(ctx, code, func(ac *AuthCode) error { seen = ac; return errVerifyRejected })
		if !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过时返回 %v, 期望原样返回核对的错误", err)
		}
		if seen == nil || seen.ClientID != e.tag || seen.PKCEChallenge != "challenge-a" || seen.RedirectURI != "https://app.example.test/cb" {
			t.Errorf("核对拿到的记录 = %+v, 期望签发时的那条", seen)
		}
		// 没被消费: 带对参数重试照常成功, 而不是被当成重放 (家族也没被撤销)
		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); err != nil {
			t.Fatalf("核对不通过之后的重试返回 %v, 期望成功", err)
		}
		e.mustConsumeRefresh(t, family, "同家族的 refresh")
	})

	t.Run("授权码: 已消费的再出现即重放, 不经过核对", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		family := e.insertRefresh(t, "f", hashOpaque(code), later())
		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		called := false
		_, err := e.store.ConsumeCode(ctx, code, func(*AuthCode) error { called = true; return errVerifyRejected })
		if !errors.Is(err, ErrCodeReplayed) {
			t.Fatalf("重放返回 %v, 期望 ErrCodeReplayed —— 核对不通过不能掩盖重放", err)
		}
		if called {
			t.Error("重放的授权码仍被交给核对")
		}
		e.mustBeRevoked(t, family, "被重放的授权码签出的 refresh")
	})

	t.Run("授权码: 已消费又已过期的再出现仍是重放", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCodeWith(t, "a", earlier(), true)
		family := e.insertRefresh(t, "f", hashOpaque(code), later())
		other := e.insertRefresh(t, "o", "family-other-"+e.tag, later())

		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); !errors.Is(err, ErrCodeReplayed) {
			t.Fatalf("返回 %v, 期望 ErrCodeReplayed —— 过期不改变它被用过两次这个事实", err)
		}
		e.mustBeRevoked(t, family, "它签出的 refresh")
		e.mustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("授权码: 并发消费恰好一个成功", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		if n := countSuccesses(8, func() error { _, err := e.store.ConsumeCode(ctx, code, acceptCode); return err }); n != 1 {
			t.Errorf("8 个并发兑换中 %d 个成功, 期望恰好 1 个 —— 一次授权被用了多次", n)
		}
	})

	t.Run("授权码: 同一哈希不能登记两次", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later())
		err := e.store.InsertCode(ctx, &AuthCode{
			CodeHash: hashOpaque(code), ClientID: e.tag, UserID: 8,
			RedirectURI: "https://app.example.test/cb", Scope: "openid",
			PKCEChallenge: "x", ExpiresAt: later(),
		})
		if err == nil {
			t.Error("同一 code_hash 登记了两次 —— 后一条会让兑换取回错的用户")
		}
	})

	t.Run("refresh: 首次消费取回记录, 只作废它自己", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.insertRefresh(t, "r1", "family-"+e.tag, later())
		r2 := e.insertRefresh(t, "r2", "family-"+e.tag, later())

		rt, err := e.store.ConsumeRefresh(ctx, r1, acceptRefresh)
		if err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		want := RefreshToken{TokenHash: hashOpaque(r1), FamilyID: "family-" + e.tag, UserID: 7, ClientID: e.tag, Scope: "openid email"}
		got := RefreshToken{TokenHash: rt.TokenHash, FamilyID: rt.FamilyID, UserID: rt.UserID, ClientID: rt.ClientID, Scope: rt.Scope}
		if got != want {
			t.Errorf("取回的记录不符\n  得到: %+v\n  期望: %+v", got, want)
		}
		if rt.AuthTime == nil || !rt.AuthTime.Equal(contractAuthTime) {
			t.Errorf("取回的认证时刻 = %v, 期望 %v", rt.AuthTime, contractAuthTime)
		}
		if rt.FamilyStartedAt == nil || !rt.FamilyStartedAt.Equal(contractAuthTime) {
			t.Errorf("取回的链起点 = %v, 期望 %v", rt.FamilyStartedAt, contractAuthTime)
		}
		e.mustConsumeRefresh(t, r2, "同家族的另一张 (正常滚动不连坐)")
	})

	t.Run("refresh: 再次使用是重放, 撤销整个家族", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.insertRefresh(t, "r1", "family-a-"+e.tag, later())
		r2 := e.insertRefresh(t, "r2", "family-a-"+e.tag, later())
		other := e.insertRefresh(t, "o", "family-b-"+e.tag, later())

		if _, err := e.store.ConsumeRefresh(ctx, r1, acceptRefresh); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, r1, acceptRefresh); !errors.Is(err, ErrRefreshReplayed) {
			t.Fatalf("再次使用返回 %v, 期望 ErrRefreshReplayed", err)
		}
		e.mustBeRevoked(t, r2, "同家族的另一张")
		e.mustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("refresh: 不存在与已过期都不是重放", func(t *testing.T) {
		e := newEnv(t)
		expired := e.insertRefresh(t, "expired", "family-"+e.tag, earlier())
		live := e.insertRefresh(t, "live", "family-"+e.tag, later())

		if _, err := e.store.ConsumeRefresh(ctx, e.tag+"-never-issued", acceptRefresh); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("不存在的 refresh 返回 %v, 期望 ErrRefreshInvalid", err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, expired, acceptRefresh); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("过期的 refresh 返回 %v, 期望 ErrRefreshInvalid", err)
		}
		e.mustConsumeRefresh(t, live, "过期那张同家族的 (过期不该触发撤销)")
	})

	t.Run("refresh: 核对不通过时原样返回错误, 不吊销", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.insertRefresh(t, "r1", "family-"+e.tag, later())
		r2 := e.insertRefresh(t, "r2", "family-"+e.tag, later())

		var seen *RefreshToken
		_, err := e.store.ConsumeRefresh(ctx, r1, func(rt *RefreshToken) error { seen = rt; return errVerifyRejected })
		if !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过时返回 %v, 期望原样返回核对的错误", err)
		}
		if seen == nil || seen.FamilyID != "family-"+e.tag || seen.ClientID != e.tag {
			t.Errorf("核对拿到的记录 = %+v, 期望签发时的那条", seen)
		}
		e.mustConsumeRefresh(t, r1, "核对不通过之后的重试")
		e.mustConsumeRefresh(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 已吊销的再出现即重放, 不经过核对", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.insertRefresh(t, "r1", "family-"+e.tag, later())
		r2 := e.insertRefresh(t, "r2", "family-"+e.tag, later())
		e.mustConsumeRefresh(t, r1, "首次")
		called := false
		_, err := e.store.ConsumeRefresh(ctx, r1, func(*RefreshToken) error { called = true; return errVerifyRejected })
		if !errors.Is(err, ErrRefreshReplayed) {
			t.Fatalf("重放返回 %v, 期望 ErrRefreshReplayed", err)
		}
		if called {
			t.Error("重放的 refresh 仍被交给核对")
		}
		e.mustBeRevoked(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 已吊销又已过期的再出现仍是重放", func(t *testing.T) {
		e := newEnv(t)
		old := e.insertRefreshWith(t, "old", "family-a-"+e.tag, earlier(), true)
		live := e.insertRefresh(t, "live", "family-a-"+e.tag, later())
		other := e.insertRefresh(t, "o", "family-b-"+e.tag, later())

		if _, err := e.store.ConsumeRefresh(ctx, old, acceptRefresh); !errors.Is(err, ErrRefreshReplayed) {
			t.Fatalf("返回 %v, 期望 ErrRefreshReplayed", err)
		}
		e.mustBeRevoked(t, live, "同家族仍有效的那张")
		e.mustConsumeRefresh(t, other, "别的家族")
	})

	t.Run("refresh: 并发消费恰好一个成功", func(t *testing.T) {
		e := newEnv(t)
		r := e.insertRefresh(t, "r", "family-"+e.tag, later())
		if n := countSuccesses(8, func() error { _, err := e.store.ConsumeRefresh(ctx, r, acceptRefresh); return err }); n != 1 {
			t.Errorf("8 个并发刷新中 %d 个成功, 期望恰好 1 个", n)
		}
	})

	// 家族标识为空的行不属于任何家族: 它的重放只作废它自己,
	// 不能变成"撤销所有家族标识为空的行"。
	t.Run("refresh: 空家族标识的重放不波及别的行", func(t *testing.T) {
		e := newEnv(t)
		a := e.insertRefresh(t, "a", "", later())
		b := e.insertRefresh(t, "b", "", later())

		if _, err := e.store.ConsumeRefresh(ctx, a, acceptRefresh); err != nil {
			t.Fatalf("首次消费失败: %v", err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, a, acceptRefresh); !errors.Is(err, ErrRefreshReplayed) {
			t.Fatalf("再次使用返回 %v, 期望 ErrRefreshReplayed", err)
		}
		e.mustConsumeRefresh(t, b, "另一张家族标识为空的 refresh")
	})

	t.Run("pairwise: 登记后可反查, 重复登记不报错, 查不到返回 0", func(t *testing.T) {
		e := newEnv(t)
		const sub = "0000000000000000000000000000000000000000000000000000000000000001"
		for i := range 2 {
			if err := e.store.RecordPairwiseSub(ctx, e.tag, sub, 42); err != nil {
				t.Fatalf("第 %d 次登记失败: %v", i+1, err)
			}
		}
		if got, err := e.store.LookupPairwiseSub(ctx, e.tag, sub); err != nil || got != 42 {
			t.Errorf("反查得到 (%d, %v), 期望 (42, nil)", got, err)
		}
		if got, err := e.store.LookupPairwiseSub(ctx, e.tag, "never-recorded"); err != nil || got != 0 {
			t.Errorf("查不到时得到 (%d, %v), 期望 (0, nil)", got, err)
		}
	})

	t.Run("资源: 授权码与 refresh 记下的资源原样取回", func(t *testing.T) {
		e := newEnv(t)
		const res = "https://api.example.test/mcp"
		code := e.tag + "-code-res"
		if err := e.store.InsertCode(ctx, &AuthCode{
			CodeHash: hashOpaque(code), ClientID: e.tag, UserID: 7, RedirectURI: "https://app.example.test/cb",
			Scope: "api.read", PKCEChallenge: "c", ExpiresAt: later(), Resource: res,
		}); err != nil {
			t.Fatal(err)
		}
		ac, err := e.store.ConsumeCode(ctx, code, func(ac *AuthCode) error {
			if ac.Resource != res {
				return fmt.Errorf("核对拿到的资源 = %q", ac.Resource)
			}
			return nil
		})
		if err != nil || ac.Resource != res {
			t.Fatalf("消费授权码: %v, 资源 = %q", err, resourceOf(ac))
		}
		token := e.tag + "-refresh-res"
		started := contractAuthTime
		if err := e.store.InsertRefresh(ctx, &RefreshToken{
			TokenHash: hashOpaque(token), FamilyID: "f-res", UserID: 7, ClientID: e.tag,
			Scope: "api.read", ExpiresAt: later(), FamilyStartedAt: &started, Resource: res,
		}); err != nil {
			t.Fatal(err)
		}
		rt, err := e.store.ConsumeRefresh(ctx, token, acceptRefresh)
		if err != nil || rt.Resource != res {
			t.Fatalf("消费 refresh: %v, 资源 = %+v", err, rt)
		}
		// 对照: 不带资源的记录取回空串
		plain, err := e.store.ConsumeCode(ctx, e.insertCode(t, "plain", later()), acceptCode)
		if err != nil || plain.Resource != "" {
			t.Errorf("普通登录的授权码: %v, 资源 = %q", err, resourceOf(plain))
		}
	})

	t.Run("撤销同意: (用户, client, 资源) 的 refresh 与未兑换的授权码过期, 不算重放, 别的不动", func(t *testing.T) {
		e := newEnv(t)
		const res = "https://api.example.test/mcp"
		started := contractAuthTime
		insertR := func(name string, userID int64, resource string) string {
			token := e.tag + "-refresh-" + name
			if err := e.store.InsertRefresh(ctx, &RefreshToken{
				TokenHash: hashOpaque(token), FamilyID: "f-" + name, UserID: userID, ClientID: e.tag,
				ExpiresAt: later(), FamilyStartedAt: &started, Resource: resource,
			}); err != nil {
				t.Fatal(err)
			}
			return token
		}
		target := insertR("target", 7, res)
		login := insertR("login", 7, "")
		otherUser := insertR("other-user", 8, res)
		code := e.tag + "-code-target"
		if err := e.store.InsertCode(ctx, &AuthCode{
			CodeHash: hashOpaque(code), ClientID: e.tag, UserID: 7, RedirectURI: "https://app.example.test/cb",
			PKCEChallenge: "c", ExpiresAt: later(), Resource: res,
		}); err != nil {
			t.Fatal(err)
		}

		n, err := e.store.ExpireGrant(ctx, 7, e.tag, res, time.Now())
		if err != nil || n != 1 {
			t.Fatalf("作废了 %d 条 refresh (%v), 期望 1", n, err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, target, acceptRefresh); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("作废的 refresh 再用: %v, 期望 ErrRefreshInvalid (不是重放)", err)
		}
		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); !errors.Is(err, ErrCodeInvalid) {
			t.Errorf("作废的授权码再用: %v, 期望 ErrCodeInvalid", err)
		}
		e.mustConsumeRefresh(t, login, "同一人同一 client 的登录 refresh")
		e.mustConsumeRefresh(t, otherUser, "别人的 refresh")
		// 再撤一次: 没有可作废的
		if n, err := e.store.ExpireGrant(ctx, 7, e.tag, res, time.Now()); err != nil || n != 0 {
			t.Errorf("再撤一次作废了 %d 条 (%v)", n, err)
		}
		// 资源为空串: 作废登录的授权
		fresh := insertR("login-2", 7, "")
		if n, err := e.store.ExpireGrant(ctx, 7, e.tag, "", time.Now()); err != nil || n != 1 {
			t.Errorf("作废登录授权: %d 条 (%v), 期望 1", n, err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, fresh, acceptRefresh); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("作废的登录 refresh 再用: %v", err)
		}
	})

	t.Run("撤销接口: 核对归属后作废整个家族 (含已滚动掉的那张交来的情况), 不算重放", func(t *testing.T) {
		e := newEnv(t)
		old := e.insertRefreshWith(t, "old", "fam", later(), true) // 已滚动掉
		current := e.insertRefresh(t, "cur", "fam", later())
		other := e.insertRefresh(t, "other", "fam-other", later())

		if _, _, err := e.store.RevokeRefreshFamily(ctx, old, func(*RefreshToken) error { return errVerifyRejected }, time.Now()); !errors.Is(err, errVerifyRejected) {
			t.Fatalf("核对不通过: %v", err)
		}
		e.mustConsumeRefresh(t, current, "核对不通过时同家族的 refresh")
		next := e.insertRefresh(t, "next", "fam", later())

		rt, n, err := e.store.RevokeRefreshFamily(ctx, old, acceptRefresh, time.Now())
		if err != nil || n != 1 || rt == nil || rt.FamilyID != "fam" {
			t.Fatalf("撤销: %+v, %d 条 (%v), 期望作废家族里仍有效的 1 条", rt, n, err)
		}
		if _, err := e.store.ConsumeRefresh(ctx, next, acceptRefresh); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("作废后再用: %v, 期望 ErrRefreshInvalid (不是重放)", err)
		}
		e.mustConsumeRefresh(t, other, "别的家族")
		if _, _, err := e.store.RevokeRefreshFamily(ctx, e.tag+"-never", acceptRefresh, time.Now()); !errors.Is(err, ErrRefreshInvalid) {
			t.Errorf("查不到: %v", err)
		}
	})
}

func resourceOf(ac *AuthCode) string {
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
