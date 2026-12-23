// Package storetest 协议状态存储 (store.Records) 的契约测试, 只给测试用。
//
// 逐个方法验证: 每个方法做且只做它那一条语句 (或一个事务) 该做的事 —— 条件里的每一项 (未用过、未过期、
// 同一组、同一资源……) 都有一条用例让它决定结果, 原子标记在并发下恰好一个得到 true。
// 用户编号由实现方给出 (Env.Users), 存储要原样存取它。
// 任何实现都跑同一组断言 (Run): 库里跑内存实现, akasha 外壳用它的数据库实现对着真实数据库跑。
//
// 判定 (一次性、重放、过期、核对) 与存储合起来的语义另在 op/optest。
//
// 用例写入的每一行, client_id 都以 Env.Tag 开头 (库可能是共用的, 靠它隔离与清理)。
// 唯一按时间、不按标记动数据的是 PurgeExpired: 它的用例只用 2001 年以前的截止时刻,
// 删得到的只有这个用例自己写的行。
package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Env 一个用例拿到的存储与它独有的标记。
type Env struct {
	Records store.Records
	// Tag 本用例独有; 用例写入的每一行的 client_id 都以它开头。
	Tag string
	// Users 三个互不相同的用户编号, 由实现方给出 —— 编号的形状归应用 (akasha 是十进制整数,
	// 别的应用可能是 UUID), 用例只拿它们存取、比较, 不解释。存储必须原样存取: 取回的与写入的
	// 逐字节相同 (不改大小写、不规范化、不按整数解析)。
	Users [3]account.UserID
	// ConsentByID 可选: 按行号取一条同意记录 (含已撤销的), 没有返回 nil 与 nil。经 consent.Store 看不到
	// 已撤销的行, 给了它才验得到「撤销只写撤销时刻、不删行、别的字段不动」; nil = 跳过这一项 (测试日志里说明)。
	ConsentByID func(ctx context.Context, id int64) (*consent.Record, error)
}

// NewEnv 为一个子测试造一套环境。
type NewEnv func(t *testing.T) Env

// Run 对 newEnv 造出的存储跑全部契约用例; 每个子测试调一次 newEnv。
func Run(t *testing.T, newEnv NewEnv) {
	checked := func(t *testing.T) Env {
		t.Helper()
		e := newEnv(t)
		checkUsers(t, e.Users)
		return e
	}
	runCodes(t, checked)
	runRefreshes(t, checked)
	runSettle(t, checked)
	runGrantExpiry(t, checked)
	runPairwise(t, checked)
	runConsents(t, checked)
	runUserIDs(t, checked)
}

// checkUsers Env.Users 三个都给了且互不相同 (否则用例之间的对照失效)。
func checkUsers(t *testing.T, users [3]account.UserID) {
	t.Helper()
	for i, u := range users {
		if u == "" {
			t.Fatalf("Env.Users[%d] 为空: 三个用户编号都要由实现方给出", i)
		}
		for _, v := range users[:i] {
			if u == v {
				t.Fatalf("Env.Users 里有重复的编号 %q", u)
			}
		}
	}
}

// concurrency 并发用例的调用者数。
const concurrency = 16

// 时刻都取整秒: 存储的时间列可能只存到秒。
var (
	authTime = time.Unix(1700000000, 0)
	// purgeBase PurgeExpired 用例的截止时刻: 远在任何真实或别的用例写入的过期时刻之前。
	purgeBase = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
)

func clock() (now, later, earlier time.Time) {
	now = time.Now().Truncate(time.Second)
	return now, now.Add(time.Hour), now.Add(-time.Hour)
}

// hashOf 本用例里名为 name 的凭证的哈希 (存储只见哈希)。
func (e Env) hashOf(name string) string { return op.HashOpaque(e.Tag + "-" + name) }

func (e Env) insertCode(t *testing.T, ac op.AuthCode) *op.AuthCode {
	t.Helper()
	if ac.ClientID == "" {
		ac.ClientID = e.Tag
	}
	if ac.RedirectURI == "" {
		ac.RedirectURI = "https://app.example.test/cb"
	}
	if ac.PKCEChallenge == "" {
		ac.PKCEChallenge = "challenge"
	}
	if ac.Scope == "" {
		ac.Scope = "openid"
	}
	if err := e.Records.InsertCode(context.Background(), &ac); err != nil {
		t.Fatalf("登记授权码失败: %v", err)
	}
	return &ac
}

func (e Env) insertRefresh(t *testing.T, rt op.RefreshToken) *op.RefreshToken {
	t.Helper()
	if rt.ClientID == "" {
		rt.ClientID = e.Tag
	}
	if rt.Scope == "" {
		rt.Scope = "openid"
	}
	if err := optest.SeedRefresh(context.Background(), e.Records, &rt); err != nil {
		t.Fatalf("登记 refresh 失败: %v", err)
	}
	return &rt
}

func (e Env) code(t *testing.T, hash string) *op.AuthCode {
	t.Helper()
	ac, err := e.Records.FindCode(context.Background(), hash)
	if err != nil || ac == nil {
		t.Fatalf("取授权码: %+v (%v)", ac, err)
	}
	return ac
}

func (e Env) refresh(t *testing.T, hash string) *op.RefreshToken {
	t.Helper()
	rt, err := e.Records.FindRefresh(context.Background(), hash)
	if err != nil || rt == nil {
		t.Fatalf("取 refresh: %+v (%v)", rt, err)
	}
	return rt
}

func runCodes(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("授权码: 登记后按哈希原样取回; 查不到返回 nil; 同一哈希不能登记两次", func(t *testing.T) {
		e := newEnv(t)
		_, later, _ := clock()
		at := authTime
		want := e.insertCode(t, op.AuthCode{
			CodeHash: e.hashOf("a"), UserID: e.Users[0], RedirectURI: "https://app.example.test/cb",
			Scope: "openid email", Nonce: "nonce-a", PKCEChallenge: "challenge-a", ExpiresAt: later,
			AuthTime: &at, Resource: "https://api.example.test/mcp",
		})
		got := e.code(t, e.hashOf("a"))
		if got.AuthTime == nil || !got.AuthTime.Equal(authTime) || !got.ExpiresAt.Equal(later) {
			t.Errorf("取回的时刻不符: 认证 %v, 过期 %v", got.AuthTime, got.ExpiresAt)
		}
		got.ID, got.AuthTime, got.ExpiresAt = want.ID, want.AuthTime, want.ExpiresAt
		if *got != *want {
			t.Errorf("取回的记录与登记的不同\n  得到: %+v\n  期望: %+v", *got, *want)
		}

		// 没有认证时刻与资源的: 取回 nil 与空串
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("plain"), UserID: e.Users[0], ExpiresAt: later})
		if plain := e.code(t, e.hashOf("plain")); plain.AuthTime != nil || plain.Resource != "" || plain.Consumed {
			t.Errorf("没有认证时刻与资源的授权码取回 %+v", plain)
		}
		if ac, err := e.Records.FindCode(ctx, e.hashOf("never")); ac != nil || err != nil {
			t.Errorf("查不到时得到 (%+v, %v), 期望 (nil, nil)", ac, err)
		}
		dup := op.AuthCode{CodeHash: e.hashOf("a"), ClientID: e.Tag, UserID: e.Users[1], RedirectURI: "https://app.example.test/cb",
			Scope: "openid", PKCEChallenge: "x", ExpiresAt: later}
		if err := e.Records.InsertCode(ctx, &dup); err == nil {
			t.Error("同一哈希登记了两次 —— 后一条会让兑换取回错的用户")
		}
		if again := e.code(t, e.hashOf("a")); again.UserID != e.Users[0] {
			t.Errorf("登记第二次之后取回的用户 = %v, 期望仍是 %v", again.UserID, e.Users[0])
		}
		// 取回的是副本: 调用方改它不影响存着的那条
		got.Consumed, got.ClientID = true, "changed"
		if again := e.code(t, e.hashOf("a")); again.Consumed || again.ClientID != e.Tag {
			t.Errorf("改了取回的记录, 存着的跟着变了: %+v", again)
		}
	})

	t.Run("授权码: ExchangeCode 只标未用过且未过期的, 只标一次; next 为 nil 时只标记", func(t *testing.T) {
		e := newEnv(t)
		now, later, earlier := clock()
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("fresh"), UserID: e.Users[0], ExpiresAt: later})
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("other"), UserID: e.Users[0], ExpiresAt: later})
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("expired"), UserID: e.Users[0], ExpiresAt: earlier})
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("used"), UserID: e.Users[0], ExpiresAt: later, Consumed: true})

		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("fresh"), now, nil); err != nil || !ok {
			t.Fatalf("未用过的: (%v, %v), 期望标上", ok, err)
		}
		if !e.code(t, e.hashOf("fresh")).Consumed {
			t.Error("标上之后取回的仍是未用过")
		}
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("fresh"), now, nil); err != nil || ok {
			t.Errorf("第二次: (%v, %v), 期望没标上 —— 一张授权码被用了两次", ok, err)
		}
		if e.code(t, e.hashOf("other")).Consumed {
			t.Error("别的授权码被一起标成了已用")
		}
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("expired"), now, nil); err != nil || ok {
			t.Errorf("已过期的: (%v, %v), 期望没标上", ok, err)
		}
		if e.code(t, e.hashOf("expired")).Consumed {
			t.Error("已过期的被标成了已用")
		}
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("used"), now, nil); err != nil || ok {
			t.Errorf("登记时就已用过的: (%v, %v), 期望没标上", ok, err)
		}
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("never"), now, nil); err != nil || ok {
			t.Errorf("不存在的: (%v, %v), 期望 (false, nil)", ok, err)
		}
	})

	t.Run("授权码: 过期时刻恰好等于 now 算已过期", func(t *testing.T) {
		e := newEnv(t)
		_, later, _ := clock()
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("edge"), UserID: e.Users[0], ExpiresAt: later})
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("edge"), later, nil); err != nil || ok {
			t.Errorf("now = 过期时刻: (%v, %v), 期望没标上", ok, err)
		}
		if ok, err := e.Records.ExchangeCode(ctx, e.hashOf("edge"), later.Add(-time.Second), nil); err != nil || !ok {
			t.Errorf("早一秒: (%v, %v), 期望标上", ok, err)
		}
	})

	t.Run("授权码: 并发标记恰好一个得到 true", func(t *testing.T) {
		e := newEnv(t)
		now, later, _ := clock()
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("race"), UserID: e.Users[0], ExpiresAt: later})
		wins, errs := race(func() (bool, error) { return e.Records.ExchangeCode(ctx, e.hashOf("race"), now, nil) })
		if len(errs) != 0 || wins != 1 {
			t.Errorf("%d 个并发调用中 %d 个标上 (错误 %v), 期望恰好 1 个 —— 一次授权被兑换了多次", concurrency, wins, errs)
		}
	})
}

func runRefreshes(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("refresh: 登记后按哈希原样取回; 查不到返回 nil; 同一哈希不能登记两次", func(t *testing.T) {
		e := newEnv(t)
		_, later, _ := clock()
		at, started := authTime, authTime.Add(time.Minute)
		want := e.insertRefresh(t, op.RefreshToken{
			TokenHash: e.hashOf("a"), FamilyID: "f-" + e.Tag, UserID: e.Users[0], Scope: "openid email offline_access",
			ExpiresAt: later, AuthTime: &at, FamilyStartedAt: &started, Resource: "https://api.example.test/mcp",
		})
		got := e.refresh(t, e.hashOf("a"))
		if got.AuthTime == nil || !got.AuthTime.Equal(at) || got.FamilyStartedAt == nil || !got.FamilyStartedAt.Equal(started) ||
			!got.ExpiresAt.Equal(later) {
			t.Errorf("取回的时刻不符: 认证 %v, 链起点 %v, 过期 %v", got.AuthTime, got.FamilyStartedAt, got.ExpiresAt)
		}
		got.ID, got.AuthTime, got.FamilyStartedAt, got.ExpiresAt = want.ID, want.AuthTime, want.FamilyStartedAt, want.ExpiresAt
		if *got != *want {
			t.Errorf("取回的记录与登记的不同\n  得到: %+v\n  期望: %+v", *got, *want)
		}

		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("plain"), UserID: e.Users[0], ExpiresAt: later})
		if plain := e.refresh(t, e.hashOf("plain")); plain.AuthTime != nil || plain.FamilyStartedAt != nil ||
			plain.Resource != "" || plain.FamilyID != "" || plain.Revoked {
			t.Errorf("没有认证时刻、链起点、资源与组号的 refresh 取回 %+v", plain)
		}
		if rt, err := e.Records.FindRefresh(ctx, e.hashOf("never")); rt != nil || err != nil {
			t.Errorf("查不到时得到 (%+v, %v), 期望 (nil, nil)", rt, err)
		}
		dup := op.RefreshToken{TokenHash: e.hashOf("a"), ClientID: e.Tag, UserID: e.Users[1], Scope: "openid", ExpiresAt: later}
		if err := optest.SeedRefresh(ctx, e.Records, &dup); err == nil {
			t.Error("同一哈希登记了两次")
		}
		got.Revoked, got.FamilyID = true, "changed"
		if again := e.refresh(t, e.hashOf("a")); again.Revoked || again.FamilyID != "f-"+e.Tag {
			t.Errorf("改了取回的记录, 存着的跟着变了: %+v", again)
		}
	})

	t.Run("refresh: RotateRefresh 只标未吊销且未过期的, 只标一次; next 为 nil 时只标记", func(t *testing.T) {
		e := newEnv(t)
		now, later, earlier := clock()
		family := "f-" + e.Tag
		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("active"), FamilyID: family, UserID: e.Users[0], ExpiresAt: later})
		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("sibling"), FamilyID: family, UserID: e.Users[0], ExpiresAt: later})
		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("expired"), FamilyID: family, UserID: e.Users[0], ExpiresAt: earlier})
		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("revoked"), FamilyID: family, UserID: e.Users[0], ExpiresAt: later, Revoked: true})

		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("active"), now, nil); err != nil || !ok {
			t.Fatalf("有效的: (%v, %v), 期望标上", ok, err)
		}
		if !e.refresh(t, e.hashOf("active")).Revoked {
			t.Error("标上之后取回的仍是未吊销")
		}
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("active"), now, nil); err != nil || ok {
			t.Errorf("第二次: (%v, %v), 期望没标上", ok, err)
		}
		if e.refresh(t, e.hashOf("sibling")).Revoked {
			t.Error("同组的另一张被一起吊销了 (正常滚动不连坐)")
		}
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("expired"), now, nil); err != nil || ok {
			t.Errorf("已过期的: (%v, %v), 期望没标上", ok, err)
		}
		if e.refresh(t, e.hashOf("expired")).Revoked {
			t.Error("已过期的被标成了已吊销")
		}
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("revoked"), now, nil); err != nil || ok {
			t.Errorf("登记时就已吊销的: (%v, %v), 期望没标上", ok, err)
		}
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("never"), now, nil); err != nil || ok {
			t.Errorf("不存在的: (%v, %v), 期望 (false, nil)", ok, err)
		}
		// 过期时刻恰好等于 now 算已过期
		if ok, err := e.Records.RotateRefresh(ctx, e.hashOf("sibling"), later, nil); err != nil || ok {
			t.Errorf("now = 过期时刻: (%v, %v), 期望没标上", ok, err)
		}
	})

	t.Run("refresh: 并发标记恰好一个得到 true", func(t *testing.T) {
		e := newEnv(t)
		now, later, _ := clock()
		e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("race"), FamilyID: "f-" + e.Tag, UserID: e.Users[0], ExpiresAt: later})
		wins, errs := race(func() (bool, error) { return e.Records.RotateRefresh(ctx, e.hashOf("race"), now, nil) })
		if len(errs) != 0 || wins != 1 {
			t.Errorf("%d 个并发调用中 %d 个标上 (错误 %v), 期望恰好 1 个", concurrency, wins, errs)
		}
	})

	t.Run("refresh: RevokeFamily 吊销这一组里还没吊销的 (不论是否过期), 返回条数; 别的组与空组号不动", func(t *testing.T) {
		e := newEnv(t)
		_, later, earlier := clock()
		family, other := "f-"+e.Tag, "g-"+e.Tag
		for name, rt := range map[string]op.RefreshToken{
			"a":       {FamilyID: family, ExpiresAt: later},
			"b":       {FamilyID: family, ExpiresAt: later},
			"expired": {FamilyID: family, ExpiresAt: earlier},
			"revoked": {FamilyID: family, ExpiresAt: later, Revoked: true},
			"other":   {FamilyID: other, ExpiresAt: later},
			"orphan1": {FamilyID: "", ExpiresAt: later},
			"orphan2": {FamilyID: "", ExpiresAt: later},
		} {
			rt.TokenHash, rt.UserID = e.hashOf(name), e.Users[0]
			e.insertRefresh(t, rt)
		}

		if n, err := e.Records.RevokeFamily(ctx, family); err != nil || n != 3 {
			t.Errorf("吊销了 %d 条 (%v), 期望 3 (a、b 与已过期的那张; 已吊销的不算)", n, err)
		}
		for _, name := range []string{"a", "b", "expired", "revoked"} {
			if !e.refresh(t, e.hashOf(name)).Revoked {
				t.Errorf("%s 没被吊销", name)
			}
		}
		if e.refresh(t, e.hashOf("other")).Revoked {
			t.Error("别的组被波及 —— 会把无关用户一起踢下线")
		}
		if n, err := e.Records.RevokeFamily(ctx, family); err != nil || n != 0 {
			t.Errorf("再吊销一次: %d 条 (%v), 期望 0", n, err)
		}
		if n, err := e.Records.RevokeFamily(ctx, ""); err != nil || n != 0 {
			t.Errorf("空组号: %d 条 (%v), 期望 0", n, err)
		}
		for _, name := range []string{"orphan1", "orphan2"} {
			if e.refresh(t, e.hashOf(name)).Revoked {
				t.Errorf("空组号把没有组号的 %s 吊销了 —— 空组号不是一个组", name)
			}
		}
	})

	t.Run("refresh: ExpireFamily 让这一组仍有效的在 at 过期, 返回条数; 已吊销、已过期、别的组、空组号不动", func(t *testing.T) {
		e := newEnv(t)
		now, later, earlier := clock()
		family, other := "f-"+e.Tag, "g-"+e.Tag
		for name, rt := range map[string]op.RefreshToken{
			"a":       {FamilyID: family, ExpiresAt: later},
			"b":       {FamilyID: family, ExpiresAt: later},
			"expired": {FamilyID: family, ExpiresAt: earlier},
			"revoked": {FamilyID: family, ExpiresAt: later, Revoked: true},
			"other":   {FamilyID: other, ExpiresAt: later},
			"orphan":  {FamilyID: "", ExpiresAt: later},
		} {
			rt.TokenHash, rt.UserID = e.hashOf(name), e.Users[0]
			e.insertRefresh(t, rt)
		}

		if n, err := e.Records.ExpireFamily(ctx, family, now); err != nil || n != 2 {
			t.Errorf("作废了 %d 条 (%v), 期望 2", n, err)
		}
		for name, want := range map[string]time.Time{"a": now, "b": now, "expired": earlier, "revoked": later, "other": later, "orphan": later} {
			rt := e.refresh(t, e.hashOf(name))
			if !rt.ExpiresAt.Equal(want) {
				t.Errorf("%s 的过期时刻 = %v, 期望 %v", name, rt.ExpiresAt, want)
			}
			if rt.Revoked != (name == "revoked") {
				t.Errorf("%s 的吊销状态被改了: %v —— 作废用过期, 不用吊销 (吊销的再出现会被当成重放)", name, rt.Revoked)
			}
		}
		if n, err := e.Records.ExpireFamily(ctx, "", now); err != nil || n != 0 {
			t.Errorf("空组号: %d 条 (%v), 期望 0", n, err)
		}
		if rt := e.refresh(t, e.hashOf("orphan")); !rt.ExpiresAt.Equal(later) {
			t.Error("空组号把没有组号的行作废了")
		}
	})

	t.Run("refresh: ExpireRefresh 只让这一张在 at 过期; 已吊销、已过期的不动", func(t *testing.T) {
		e := newEnv(t)
		now, later, earlier := clock()
		for name, rt := range map[string]op.RefreshToken{
			"a":       {ExpiresAt: later},
			"b":       {ExpiresAt: later},
			"expired": {ExpiresAt: earlier},
			"revoked": {ExpiresAt: later, Revoked: true},
		} {
			rt.TokenHash, rt.UserID = e.hashOf(name), e.Users[0]
			e.insertRefresh(t, rt)
		}
		if n, err := e.Records.ExpireRefresh(ctx, e.hashOf("a"), now); err != nil || n != 1 {
			t.Errorf("作废了 %d 条 (%v), 期望 1", n, err)
		}
		if rt := e.refresh(t, e.hashOf("a")); !rt.ExpiresAt.Equal(now) || rt.Revoked {
			t.Errorf("作废后: %+v", rt)
		}
		if rt := e.refresh(t, e.hashOf("b")); !rt.ExpiresAt.Equal(later) {
			t.Error("另一张同样没有组号的被一起作废了")
		}
		for name, want := range map[string]time.Time{"expired": earlier, "revoked": later} {
			if n, err := e.Records.ExpireRefresh(ctx, e.hashOf(name), now); err != nil || n != 0 {
				t.Errorf("%s: %d 条 (%v), 期望 0", name, n, err)
			}
			if rt := e.refresh(t, e.hashOf(name)); !rt.ExpiresAt.Equal(want) {
				t.Errorf("%s 的过期时刻被改成 %v", name, rt.ExpiresAt)
			}
		}
		if n, err := e.Records.ExpireRefresh(ctx, e.hashOf("never"), now); err != nil || n != 0 {
			t.Errorf("不存在的: %d 条 (%v)", n, err)
		}
	})
}

func runGrantExpiry(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("ExpireGrant: (用户, client, 资源) 有效的 refresh 与未兑换的授权码在 at 过期, 返回 refresh 条数; 别的不动", func(t *testing.T) {
		e := newEnv(t)
		now, later, _ := clock()
		const res = "https://api.example.test/mcp"
		otherClient := e.Tag + "-x"
		refreshes := map[string]op.RefreshToken{
			"target":       {UserID: e.Users[0], Resource: res},
			"target-2":     {UserID: e.Users[0], Resource: res},
			"revoked":      {UserID: e.Users[0], Resource: res, Revoked: true},
			"login":        {UserID: e.Users[0]},
			"other-user":   {UserID: e.Users[1], Resource: res},
			"other-client": {UserID: e.Users[0], Resource: res, ClientID: otherClient},
			"other-res":    {UserID: e.Users[0], Resource: res + "/other"},
		}
		for name, rt := range refreshes {
			rt.TokenHash, rt.FamilyID, rt.ExpiresAt = e.hashOf("r-"+name), "f-"+name+"-"+e.Tag, later
			e.insertRefresh(t, rt)
		}
		codes := map[string]op.AuthCode{
			"target":     {UserID: e.Users[0], Resource: res},
			"consumed":   {UserID: e.Users[0], Resource: res, Consumed: true},
			"login":      {UserID: e.Users[0]},
			"other-user": {UserID: e.Users[1], Resource: res},
		}
		for name, ac := range codes {
			ac.CodeHash, ac.ExpiresAt = e.hashOf("c-"+name), later
			e.insertCode(t, ac)
		}

		if n, err := e.Records.ExpireGrant(ctx, e.Users[0], e.Tag, res, now); err != nil || n != 2 {
			t.Fatalf("作废了 %d 条 refresh (%v), 期望 2", n, err)
		}
		for name := range refreshes {
			rt := e.refresh(t, e.hashOf("r-"+name))
			want := later
			if name == "target" || name == "target-2" {
				want = now
			}
			if !rt.ExpiresAt.Equal(want) || rt.Revoked != (name == "revoked") {
				t.Errorf("refresh %s: 过期 %v 吊销 %v, 期望过期 %v", name, rt.ExpiresAt, rt.Revoked, want)
			}
		}
		for name := range codes {
			ac := e.code(t, e.hashOf("c-"+name))
			want := later
			if name == "target" {
				want = now
			}
			if !ac.ExpiresAt.Equal(want) || ac.Consumed != (name == "consumed") {
				t.Errorf("授权码 %s: 过期 %v 已用 %v, 期望过期 %v", name, ac.ExpiresAt, ac.Consumed, want)
			}
		}
		if n, err := e.Records.ExpireGrant(ctx, e.Users[0], e.Tag, res, now); err != nil || n != 0 {
			t.Errorf("再作废一次: %d 条 (%v), 期望 0", n, err)
		}
		// 资源为空串: 只认没有资源的 (登录的授权)
		if n, err := e.Records.ExpireGrant(ctx, e.Users[0], e.Tag, "", now); err != nil || n != 1 {
			t.Errorf("作废登录的授权: %d 条 (%v), 期望 1", n, err)
		}
		if rt := e.refresh(t, e.hashOf("r-login")); !rt.ExpiresAt.Equal(now) {
			t.Errorf("登录的 refresh 过期于 %v, 期望 %v", rt.ExpiresAt, now)
		}
		if ac := e.code(t, e.hashOf("c-login")); !ac.ExpiresAt.Equal(now) {
			t.Errorf("登录的授权码过期于 %v, 期望 %v", ac.ExpiresAt, now)
		}
		if rt := e.refresh(t, e.hashOf("r-other-res")); !rt.ExpiresAt.Equal(later) {
			t.Error("按空资源作废波及了别的资源")
		}
	})

	t.Run("PurgeExpired: 授权码与没有起点的 refresh 按过期时刻, 有起点的按这条链的起点; 三个截止时刻各管各的; pairwise 映射与同意记录不动", func(t *testing.T) {
		e := newEnv(t)
		_, later, _ := clock()
		before := op.PurgeCutoffs{CodesExpired: purgeBase, UndatedRefreshesExpired: purgeBase.Add(-24 * time.Hour), RefreshFamiliesStarted: purgeBase.Add(-240 * time.Hour)}
		codes := map[string]struct {
			expires time.Time
			purged  bool
		}{
			"old":  {purgeBase.Add(-time.Hour), true},
			"edge": {purgeBase, false}, // 等于截止时刻: 不算早于
			"live": {later, false},
		}
		for name, c := range codes {
			e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("c-" + name), UserID: e.Users[0], ExpiresAt: c.expires})
		}
		refreshes := map[string]struct {
			started, expires time.Time // started 为零 = 没有起点的旧记录
			purged           bool
		}{
			"old":  {expires: purgeBase.Add(-48 * time.Hour), purged: true},
			"edge": {expires: before.UndatedRefreshesExpired},
			// 早于授权码的截止时刻、晚于 refresh 的: 两个截止时刻用反了就会被删
			"mid":     {expires: purgeBase.Add(-time.Hour)},
			"revoked": {expires: later},
			// 有起点的: 只看起点。早已过期、但链的寿命还没结束的要留着 (用过的那一张再来, 靠它认出重放)
			"dated-old":     {started: before.RefreshFamiliesStarted.Add(-time.Hour), expires: later, purged: true},
			"dated-edge":    {started: before.RefreshFamiliesStarted, expires: purgeBase.Add(-480 * time.Hour)},
			"dated-expired": {started: before.RefreshFamiliesStarted.Add(time.Hour), expires: purgeBase.Add(-480 * time.Hour)},
		}
		for name, r := range refreshes {
			rt := op.RefreshToken{TokenHash: e.hashOf("r-" + name), FamilyID: "f-" + e.Tag, UserID: e.Users[0],
				ExpiresAt: r.expires, Revoked: name == "revoked" || name == "dated-expired"}
			if !r.started.IsZero() {
				rt.FamilyStartedAt = &r.started
			}
			e.insertRefresh(t, rt)
		}
		sub := e.hashOf("sub")
		if err := e.Records.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[0]); err != nil {
			t.Fatal(err)
		}
		if err := e.Records.Insert(ctx, consentRecord(e.Tag, e.Users[0], purgeBase.Add(-48*time.Hour))); err != nil {
			t.Fatal(err)
		}

		nc, nr, err := e.Records.PurgeExpired(ctx, before)
		if err != nil || nc != 1 || nr != 2 {
			t.Fatalf("删了 %d 条授权码、%d 条 refresh (%v), 期望 1 与 2", nc, nr, err)
		}
		for name, c := range codes {
			ac, err := e.Records.FindCode(ctx, e.hashOf("c-"+name))
			if err != nil || (ac == nil) != c.purged {
				t.Errorf("授权码 %s: 还在 = %v (%v), 期望被删 = %v", name, ac != nil, err, c.purged)
			}
		}
		for name, r := range refreshes {
			rt, err := e.Records.FindRefresh(ctx, e.hashOf("r-"+name))
			if err != nil || (rt == nil) != r.purged {
				t.Errorf("refresh %s: 还在 = %v (%v), 期望被删 = %v —— 删掉在用的 refresh = 用户被静默登出, 早删用过的 = 认不出重放", name, rt != nil, err, r.purged)
			}
		}
		if got, err := e.Records.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != e.Users[0] {
			t.Errorf("清理之后反查映射得到 (%v, %v) —— pairwise 映射不在清理之列", got, err)
		}
		if recs, err := e.Records.ActiveFor(ctx, e.Users[0], e.Tag, ""); err != nil || len(recs) != 1 {
			t.Errorf("清理之后同意记录: %d 条 (%v), 期望 1", len(recs), err)
		}
	})
}

func runPairwise(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("pairwise: 登记后可反查; 重复登记不报错且后登记的为准; 按 client 区分; 查不到返回空", func(t *testing.T) {
		e := newEnv(t)
		sub := e.hashOf("sub")
		for i := range 2 {
			if err := e.Records.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[0]); err != nil {
				t.Fatalf("第 %d 次登记失败: %v", i+1, err)
			}
		}
		if err := e.Records.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[1]); err != nil {
			t.Fatalf("同一 (client, sub) 登记另一个用户时报错: %v", err)
		}
		if got, err := e.Records.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != e.Users[1] {
			t.Errorf("反查得到 (%v, %v), 期望 (%v, nil) —— 同一个人重新建过号, 要指向现在的编号", got, err, e.Users[1])
		}
		other := e.Tag + "-b"
		if err := e.Records.RecordPairwiseSub(ctx, other, sub, e.Users[2]); err != nil {
			t.Fatal(err)
		}
		if got, err := e.Records.LookupPairwiseSub(ctx, other, sub); err != nil || got != e.Users[2] {
			t.Errorf("另一个 client 的同一 sub 反查得到 (%v, %v), 期望 %v", got, err, e.Users[2])
		}
		if got, err := e.Records.LookupPairwiseSub(ctx, e.Tag, e.hashOf("never")); err != nil || got != "" {
			t.Errorf("查不到时得到 (%v, %v), 期望 (\"\", nil)", got, err)
		}
	})

	t.Run("pairwise: 同一映射并发登记都不报错", func(t *testing.T) {
		e := newEnv(t)
		sub := e.hashOf("sub")
		_, errs := race(func() (bool, error) { return true, e.Records.RecordPairwiseSub(ctx, e.Tag, sub, e.Users[0]) })
		if len(errs) != 0 {
			t.Errorf("并发登记同一映射报错: %v —— 同一用户同时在两个标签页登录就会失败", errs)
		}
		if got, err := e.Records.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != e.Users[0] {
			t.Errorf("反查得到 (%v, %v), 期望 %v", got, err, e.Users[0])
		}
	})
}

// race 让 concurrency 个 goroutine 同时调用 call, 返回得到 true 的次数与出现的错误。
func race(call func() (bool, error)) (wins int, errs []error) {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		run = make(chan struct{})
	)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-run // 尽量让它们真的同时冲进去
			ok, err := call()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			} else if ok {
				wins++
			}
		}()
	}
	close(run)
	wg.Wait()
	return wins, errs
}
