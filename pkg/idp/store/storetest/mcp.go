package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// MCPEnv 一个用例拿到的存储与它独有的标记; 各字段的要求同 Env。
type MCPEnv struct {
	Records     store.MCPRecords
	Tag         string
	Users       [3]account.UserID
	ConsentByID func(ctx context.Context, id int64) (*consent.Record, error)
}

// NewMCPEnv 为一个子测试造一套环境。
type NewMCPEnv func(t *testing.T) MCPEnv

// withPairwise 共用的契约还要 pairwise 映射, 这个入口没有它: 用内存的补上 (不测它)。
type withPairwise struct {
	store.MCPRecords
	op.PairwiseSubStore
}

// RunMCP MCP 入口的存储 (store.MCPRecords) 的契约; 每个子测试调一次 newEnv。
//
// 先跑与签发共用的两组契约 (Run: 逐个方法; optest.Run: 判定与存储合起来), 再跑它自己的: 访问令牌与 refresh 同一个动作登记、
// 作废 refresh 的每个方法都连访问令牌一起作废 (含已经换掉的那些)、并发时恰好一个登记上、停车的请求、自称的名字、按程序作废、
// 按用户清除。
func RunMCP(t *testing.T, newEnv NewMCPEnv) {
	t.Run("共用的存储契约", func(t *testing.T) {
		Run(t, func(t *testing.T) Env {
			e := newEnv(t)
			return Env{Records: withPairwise{e.Records, op.NewMemoryRecords()}, Tag: e.Tag, Users: e.Users, ConsentByID: e.ConsentByID}
		})
	})
	t.Run("共用的判定契约", func(t *testing.T) {
		optest.Run(t, func(t *testing.T) optest.Env {
			e := newEnv(t)
			return optest.Env{Store: optest.NewStore(withPairwise{e.Records, op.NewMemoryRecords()}), Tag: e.Tag,
				Users: [2]account.UserID{e.Users[0], e.Users[1]}}
		})
	})
	runMCPRegistration(t, newEnv)
	runMCPEnding(t, newEnv)
	runMCPRaces(t, newEnv)
	runMCPPrograms(t, newEnv)
	runMCPParked(t, newEnv)
}

const mcpResource = "https://app.example.test/mcp"

// thisSecond 时刻都取整秒: 存储的时间列可能只存到秒。
func thisSecond() time.Time { return time.Now().Truncate(time.Second) }

// mcpBase 登记的访问令牌的时刻都从它算, 整个进程只取一次: 登记与核对之间跨过一秒, 期望的值也不变。
var mcpBase = thisSecond()

func (e MCPEnv) hash(name string) string { return op.HashOpaque(e.Tag + "-" + name) }

// mcpGrant 一条链的归属: 用例里要多条互不相干的链作对照。
type mcpGrant struct {
	user     account.UserID
	client   string // 接在 Tag 后面
	resource string
	family   string
}

func (e MCPEnv) refresh(g mcpGrant, name string) *op.RefreshToken {
	started := thisSecond()
	return &op.RefreshToken{TokenHash: e.hash("refresh-" + name), FamilyID: e.hash("family-" + g.family), UserID: g.user, ClientID: e.Tag + g.client,
		Scope: "read write", ExpiresAt: thisSecond().Add(time.Hour), FamilyStartedAt: &started, Resource: g.resource}
}

func (e MCPEnv) access(name string) *op.AccessToken {
	return &op.AccessToken{TokenHash: e.hash("access-" + name), Scope: "read", IssuedAt: mcpBase.Add(-time.Minute), ExpiresAt: mcpBase.Add(time.Hour)}
}

func (e MCPEnv) code(t *testing.T, g mcpGrant, name string) string {
	t.Helper()
	ac := &op.AuthCode{CodeHash: e.hash("code-" + name), ClientID: e.Tag + g.client, UserID: g.user, RedirectURI: "https://client.example.test/cb",
		Scope: "read", PKCEChallenge: "challenge", ExpiresAt: thisSecond().Add(time.Hour), Resource: g.resource}
	if err := e.Records.InsertCode(context.Background(), ac); err != nil {
		t.Fatalf("登记授权码: %v", err)
	}
	return ac.CodeHash
}

// connect 兑换出名为 name 的 refresh 与访问令牌。
func (e MCPEnv) connect(t *testing.T, g mcpGrant, name string) {
	t.Helper()
	won, err := e.Records.ExchangeCodeWithAccess(context.Background(), e.code(t, g, name), thisSecond(), e.refresh(g, name), e.access(name))
	if err != nil || !won {
		t.Fatalf("兑换: %v (%v)", won, err)
	}
}

// rotate 用名为 from 的换出名为 to 的。
func (e MCPEnv) rotate(t *testing.T, g mcpGrant, from, to string) {
	t.Helper()
	won, err := e.Records.RotateRefreshWithAccess(context.Background(), e.hash("refresh-"+from), thisSecond(), e.refresh(g, to), e.access(to))
	if err != nil || !won {
		t.Fatalf("续期: %v (%v)", won, err)
	}
}

// accessLive 名为 name 的访问令牌现在有没有效; 没有登记过时报错。
func (e MCPEnv) accessLive(t *testing.T, name string) bool {
	t.Helper()
	got, err := e.Records.FindAccessToken(context.Background(), e.hash("access-"+name))
	if err != nil || got == nil {
		t.Fatalf("取访问令牌 %s: %+v (%v)", name, got, err)
	}
	return got.ExpiresAt.After(time.Now())
}

func (e MCPEnv) refreshLive(t *testing.T, name string) bool {
	t.Helper()
	rt, err := e.Records.FindRefresh(context.Background(), e.hash("refresh-"+name))
	if err != nil || rt == nil {
		t.Fatalf("取 refresh %s: %+v (%v)", name, rt, err)
	}
	return !rt.Revoked && rt.ExpiresAt.After(time.Now())
}

func runMCPRegistration(t *testing.T, newEnv NewMCPEnv) {
	ctx := context.Background()
	g := func(e MCPEnv) mcpGrant { return mcpGrant{user: e.Users[0], resource: mcpResource, family: "f"} }

	t.Run("访问令牌: 兑换与续期登记的原样取回, 连同它那张 refresh", func(t *testing.T) {
		e := newEnv(t)
		e.connect(t, g(e), "a")
		e.rotate(t, g(e), "a", "b")
		for _, name := range []string{"a", "b"} {
			want := e.access(name)
			got, err := e.Records.FindAccessToken(ctx, want.TokenHash)
			if err != nil || got == nil {
				t.Fatalf("取 %s: %v", name, err)
			}
			if got.TokenHash != want.TokenHash || got.Scope != want.Scope || !got.IssuedAt.Equal(want.IssuedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
				t.Errorf("%s 取回 %+v, 登记的是 %+v", name, got.AccessToken, want)
			}
			r := got.Refresh
			if r.TokenHash != e.hash("refresh-"+name) || r.UserID != e.Users[0] || r.ClientID != e.Tag || r.Resource != mcpResource || r.Scope != "read write" ||
				r.FamilyID != e.hash("family-f") || r.FamilyStartedAt == nil {
				t.Errorf("%s 的 refresh 不对: %+v", name, r)
			}
			byRefresh, err := e.Records.FindAccessTokenByRefresh(ctx, e.hash("refresh-"+name))
			if err != nil || byRefresh == nil || byRefresh.TokenHash != want.TokenHash || byRefresh.Scope != want.Scope || !byRefresh.ExpiresAt.Equal(want.ExpiresAt) {
				t.Errorf("按 refresh 取 %s: %+v (%v)", name, byRefresh, err)
			}
		}
		// 换掉的只是 refresh
		if !e.accessLive(t, "a") || e.refreshLive(t, "a") {
			t.Error("续期之后: 上一张访问令牌仍有效, 上一张 refresh 已换掉")
		}
	})

	t.Run("访问令牌: 没有的返回 nil; 没登记访问令牌的 refresh 照常存", func(t *testing.T) {
		e := newEnv(t)
		if got, err := e.Records.FindAccessToken(ctx, e.hash("nothing")); got != nil || err != nil {
			t.Errorf("不存在的: %+v (%v)", got, err)
		}
		for _, name := range []string{"p", "q"} { // 两张都没有访问令牌: 唯一约束不能把「没有」当成重复
			if won, err := e.Records.ExchangeCode(ctx, e.code(t, g(e), name), thisSecond(), e.refresh(g(e), name)); err != nil || !won {
				t.Fatalf("不带访问令牌的兑换: %v (%v)", won, err)
			}
		}
		if got, err := e.Records.FindAccessTokenByRefresh(ctx, e.hash("refresh-p")); got != nil || err != nil {
			t.Errorf("没登记访问令牌的 refresh: %+v (%v)", got, err)
		}
		if got, err := e.Records.FindAccessTokenByRefresh(ctx, e.hash("nothing")); got != nil || err != nil {
			t.Errorf("没有这张 refresh: %+v (%v)", got, err)
		}
	})

	t.Run("访问令牌: 登记不上时一样都没写, 旧的那张仍可用", func(t *testing.T) {
		e := newEnv(t)
		e.connect(t, g(e), "taken")
		for name, broken := range map[string]func(*op.RefreshToken, *op.AccessToken){
			"访问令牌的哈希重复":     func(_ *op.RefreshToken, a *op.AccessToken) { a.TokenHash = e.hash("access-taken") },
			"refresh 的哈希重复": func(r *op.RefreshToken, _ *op.AccessToken) { r.TokenHash = e.hash("refresh-taken") },
		} {
			t.Run(name, func(t *testing.T) {
				code := e.code(t, g(e), "x-"+name)
				rt, a := e.refresh(g(e), "x-"+name), e.access("x-"+name)
				broken(rt, a)
				if won, err := e.Records.ExchangeCodeWithAccess(ctx, code, thisSecond(), rt, a); err == nil || won {
					t.Fatalf("应出错: %v (%v)", won, err)
				}
				if ac, err := e.Records.FindCode(ctx, code); err != nil || ac == nil || ac.Consumed {
					t.Errorf("授权码被消费了: %+v (%v)", ac, err)
				}
				if won, err := e.Records.RotateRefreshWithAccess(ctx, e.hash("refresh-taken"), thisSecond(), rt, a); err == nil || won {
					t.Fatalf("应出错: %v (%v)", won, err)
				}
				if !e.refreshLive(t, "taken") || !e.accessLive(t, "taken") {
					t.Error("没换成, 旧的那张却不能用了")
				}
				if got, _ := e.Records.FindRefresh(ctx, e.hash("refresh-x-"+name)); got != nil {
					t.Error("只写进去了 refresh")
				}
				if got, _ := e.Records.FindAccessToken(ctx, e.hash("access-x-"+name)); got != nil {
					t.Error("只写进去了访问令牌")
				}
			})
		}
	})
}

// mcpEnding 作废的一种做法。
type mcpEnding struct {
	name string
	end  func(e MCPEnv, g mcpGrant) (int64, error)
}

func mcpEndings() []mcpEnding {
	ctx := context.Background()
	return []mcpEnding{
		{"RevokeFamily", func(e MCPEnv, g mcpGrant) (int64, error) {
			return e.Records.RevokeFamily(ctx, e.hash("family-"+g.family))
		}},
		{"ExpireFamily", func(e MCPEnv, g mcpGrant) (int64, error) {
			return e.Records.ExpireFamily(ctx, e.hash("family-"+g.family), thisSecond())
		}},
		{"ExpireGrant", func(e MCPEnv, g mcpGrant) (int64, error) {
			return e.Records.ExpireGrant(ctx, g.user, e.Tag+g.client, g.resource, thisSecond())
		}},
		{"ExpireClient", func(e MCPEnv, g mcpGrant) (int64, error) {
			return e.Records.ExpireClient(ctx, e.Tag+g.client, thisSecond())
		}},
	}
}

func runMCPEnding(t *testing.T, newEnv NewMCPEnv) {
	ctx := context.Background()
	for _, end := range mcpEndings() {
		t.Run("作废连访问令牌一起: "+end.name, func(t *testing.T) {
			e := newEnv(t)
			g := mcpGrant{user: e.Users[0], client: "-a", resource: mcpResource, family: "f"}
			e.connect(t, g, "1")
			e.rotate(t, g, "1", "2")
			e.rotate(t, g, "2", "3")
			other := mcpGrant{user: e.Users[1], client: "-A", resource: mcpResource, family: "other"} // 编号只差大小写的是另一个
			e.connect(t, other, "other")

			n, err := end.end(e, g)
			if err != nil || n != 1 {
				t.Fatalf("返回 %d (%v), 期望只数还有效的那一张 refresh", n, err)
			}
			for _, name := range []string{"1", "2", "3"} {
				if e.accessLive(t, name) {
					t.Errorf("第 %s 张访问令牌还有效", name)
				}
			}
			if e.refreshLive(t, "3") {
				t.Error("refresh 还有效")
			}
			if !e.accessLive(t, "other") || !e.refreshLive(t, "other") {
				t.Error("波及了不相干的")
			}
			if n, err := end.end(e, g); err != nil || n != 0 {
				t.Errorf("再来一次: %d (%v), 期望 0", n, err)
			}
			if n, err := e.Records.RevokeFamily(ctx, ""); err != nil || n != 0 || !e.accessLive(t, "other") {
				t.Errorf("空组号: %d (%v)", n, err)
			}
		})
	}

	t.Run("作废连访问令牌一起: ExpireRefresh 只动这一张", func(t *testing.T) {
		e := newEnv(t)
		g := mcpGrant{user: e.Users[0], resource: mcpResource, family: "f"}
		e.connect(t, g, "1")
		e.connect(t, mcpGrant{user: e.Users[0], resource: mcpResource, family: "f"}, "2")
		if n, err := e.Records.ExpireRefresh(ctx, e.hash("refresh-1"), thisSecond()); err != nil || n != 1 {
			t.Fatalf("%d (%v)", n, err)
		}
		if e.accessLive(t, "1") || !e.accessLive(t, "2") || !e.refreshLive(t, "2") {
			t.Error("应只作废第一张与它的访问令牌")
		}
	})

	t.Run("ExpireClient 连没兑换的授权码, 不论哪个用户", func(t *testing.T) {
		e := newEnv(t)
		for i, u := range e.Users[:2] {
			g := mcpGrant{user: u, client: "-gone", resource: mcpResource, family: string(rune('a' + i))}
			e.connect(t, g, g.family)
			e.code(t, g, "pending-"+g.family)
		}
		if n, err := e.Records.ExpireClient(ctx, e.Tag+"-gone", thisSecond()); err != nil || n != 2 {
			t.Fatalf("%d (%v), 期望两个用户各一张", n, err)
		}
		for _, f := range []string{"a", "b"} {
			ac, err := e.Records.FindCode(ctx, e.hash("code-pending-"+f))
			if err != nil || ac == nil || ac.ExpiresAt.After(time.Now()) || e.accessLive(t, f) {
				t.Errorf("%s: 授权码或访问令牌还有效: %+v (%v)", f, ac, err)
			}
		}
	})
}

// runMCPRaces 并发: 恰好一个登记上; 作废与续期同时发生时一张都不漏。
func runMCPRaces(t *testing.T, newEnv NewMCPEnv) {
	ctx := context.Background()
	const callers = 8

	t.Run("并发续期: 恰好一个换成, 没换成的那些访问令牌没有登记", func(t *testing.T) {
		e := newEnv(t)
		g := mcpGrant{user: e.Users[0], resource: mcpResource, family: "f"}
		e.connect(t, g, "old")
		wins := make([]bool, callers)
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() {
				name := string(rune('a' + i))
				wins[i], errs[i] = e.Records.RotateRefreshWithAccess(ctx, e.hash("refresh-old"), thisSecond(), e.refresh(g, name), e.access(name))
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
		won := 0
		for i, w := range wins {
			got, err := e.Records.FindAccessToken(ctx, e.hash("access-"+string(rune('a'+i))))
			if err != nil || (got != nil) != w {
				t.Errorf("第 %d 个: 换成 %v, 访问令牌登记了 %v (%v)", i, w, got != nil, err)
			}
			if w {
				won++
			}
		}
		if won != 1 {
			t.Fatalf("%d 个换成了, 期望恰好一个", won)
		}
	})

	for _, end := range mcpEndings() {
		t.Run("作废与续期同时发生, 一张都不漏: "+end.name, func(t *testing.T) {
			for round := range 12 {
				e := newEnv(t)
				g := mcpGrant{user: e.Users[0], resource: mcpResource, family: "f"}
				e.connect(t, g, "1")
				var (
					wg      sync.WaitGroup
					rotated bool
					errs    [2]error
				)
				wg.Go(func() {
					rotated, errs[0] = e.Records.RotateRefreshWithAccess(ctx, e.hash("refresh-1"), thisSecond(), e.refresh(g, "2"), e.access("2"))
				})
				wg.Go(func() { _, errs[1] = end.end(e, g) })
				wg.Wait()
				if err := errors.Join(errs[:]...); err != nil {
					t.Fatal(err)
				}
				if e.accessLive(t, "1") {
					t.Fatalf("第 %d 轮: 原来那张访问令牌还有效", round)
				}
				if rotated && (e.accessLive(t, "2") || e.refreshLive(t, "2")) {
					t.Fatalf("第 %d 轮: 换出来的那一组漏掉了", round)
				}
			}
		})
	}
}

func runMCPPrograms(t *testing.T, newEnv NewMCPEnv) {
	ctx := context.Background()

	t.Run("自称的名字: 取没撤销的里最近一次的; 最近一次签出的时刻", func(t *testing.T) {
		e := newEnv(t)
		user, a, b := e.Users[0], e.Tag+"-a", e.Tag+"-A"
		insert := func(u account.UserID, client, name string, at time.Time) {
			t.Helper()
			rec := &consent.Record{UserID: u, ClientID: client, Resource: mcpResource, Scope: "read", CreatedAt: at}
			if err := e.Records.InsertNamed(ctx, rec, name); err != nil || rec.ID == 0 {
				t.Fatalf("记下允许: %v (行号 %d)", err, rec.ID)
			}
		}
		insert(user, a, "旧名字", thisSecond().Add(-2*time.Hour))
		insert(user, a, "Claude 助手 ✓", thisSecond().Add(-time.Hour))
		insert(user, b, "", thisSecond())
		insert(e.Users[1], b, "别人的", thisSecond())
		names, err := e.Records.ClaimedNames(ctx, user)
		if err != nil || names[a] != "Claude 助手 ✓" || names[b] != "" {
			t.Fatalf("名字: %v (%v)", names, err)
		}
		if recs, err := e.Records.ActiveFor(ctx, user, a, mcpResource); err != nil || len(recs) != 2 || recs[1].Scope != "read" {
			t.Fatalf("带名字记下的也是一条允许: %+v (%v)", recs, err)
		}
		if _, err := e.Records.RevokeActive(ctx, user, a, mcpResource, thisSecond()); err != nil {
			t.Fatal(err)
		}
		if names, _ := e.Records.ClaimedNames(ctx, user); names[a] != "" {
			t.Errorf("撤销之后还有名字: %v", names)
		}

		g := mcpGrant{user: user, client: "-a", resource: mcpResource, family: "f"}
		e.connect(t, g, "1")
		later := e.access("2")
		later.IssuedAt = thisSecond()
		if won, err := e.Records.RotateRefreshWithAccess(ctx, e.hash("refresh-1"), thisSecond(), e.refresh(g, "2"), later); err != nil || !won {
			t.Fatalf("续期: %v (%v)", won, err)
		}
		if _, err := e.Records.RevokeFamily(ctx, e.hash("family-f")); err != nil {
			t.Fatal(err)
		}
		last, err := e.Records.LastIssuedAt(ctx, user, mcpResource)
		if err != nil || !last[a].Equal(later.IssuedAt) {
			t.Errorf("最近签出: %v (%v), 期望 %v (作废了也算)", last[a], err, later.IssuedAt)
		}
		if _, ok := last[b]; ok {
			t.Error("没签出过的不该在里面")
		}
		if other, err := e.Records.LastIssuedAt(ctx, user, mcpResource+"/other"); err != nil || len(other) != 0 {
			t.Errorf("别的 MCP 地址的不算: %v (%v)", other, err)
		}
	})

	t.Run("ExpireUser: 这个用户名下的全部作废, 不论哪个程序、哪个 MCP 地址; 允许的记录与别人的不动", func(t *testing.T) {
		e := newEnv(t)
		if _, err := e.Records.ExpireUser(ctx, e.Users[0], op.EndedAt); err != nil { // 同一个库上别的用例留下的, 不算进下面的条数
			t.Fatal(err)
		}
		grants := []mcpGrant{
			{user: e.Users[0], client: "-a", resource: mcpResource, family: "a"},
			{user: e.Users[0], client: "-b", resource: mcpResource + "/other", family: "b"},
			{user: e.Users[1], client: "-a", resource: mcpResource, family: "c"},
		}
		for _, g := range grants {
			e.connect(t, g, g.family)
			e.code(t, g, "pending-"+g.family)
			if err := e.Records.InsertNamed(ctx, &consent.Record{UserID: g.user, ClientID: e.Tag + g.client, Resource: g.resource, CreatedAt: thisSecond()}, "x"); err != nil {
				t.Fatal(err)
			}
		}
		e.rotate(t, grants[0], "a", "a2") // 换掉的那一张上的访问令牌也算
		if n, err := e.Records.ExpireUser(ctx, e.Users[0], op.EndedAt); err != nil || n != 2 {
			t.Fatalf("返回 %d (%v), 期望 2 张 refresh", n, err)
		}
		for _, name := range []string{"a", "a2", "b"} {
			if e.accessLive(t, name) {
				t.Errorf("访问令牌 %s 还有效", name)
			}
		}
		if e.refreshLive(t, "a2") || e.refreshLive(t, "b") {
			t.Error("refresh 还有效")
		}
		for name, live := range map[string]bool{"a": false, "b": false, "c": true} {
			ac, err := e.Records.FindCode(ctx, e.hash("code-pending-"+name))
			if err != nil || ac == nil || ac.ExpiresAt.After(time.Now()) != live {
				t.Errorf("授权码 %s: %+v (%v), 期望有效 = %v", name, ac, err, live)
			}
		}
		if !e.accessLive(t, "c") || !e.refreshLive(t, "c") {
			t.Error("波及了别人")
		}
		if recs, err := e.Records.ListActive(ctx, e.Users[0]); err != nil || countTagged(recs, e.Tag) != 2 {
			t.Errorf("允许的记录剩 %d 条 (%v), 期望 2", countTagged(recs, e.Tag), err)
		}
		if n, err := e.Records.ExpireUser(ctx, e.Users[0], op.EndedAt); err != nil || n != 0 {
			t.Errorf("再来一次: %d (%v), 期望 0", n, err)
		}
	})

	t.Run("EraseUser: 这个用户的全清掉, 别人的不动; 可重复; 空编号拒绝", func(t *testing.T) {
		e := newEnv(t)
		for i, u := range e.Users[:2] {
			g := mcpGrant{user: u, client: "-a", resource: mcpResource, family: string(rune('a' + i))}
			e.connect(t, g, g.family)
			e.code(t, g, "pending-"+g.family)
			for _, at := range []time.Time{thisSecond().Add(-time.Hour), thisSecond()} {
				if err := e.Records.InsertNamed(ctx, &consent.Record{UserID: u, ClientID: e.Tag + "-a", Resource: mcpResource, CreatedAt: at}, "x"); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := e.Records.EraseUser(ctx, ""); err == nil {
			t.Fatal("空编号应拒绝")
		}
		for range 2 {
			if err := e.Records.EraseUser(ctx, e.Users[0]); err != nil {
				t.Fatal(err)
			}
		}
		gone := func(f string) (access, code bool, consents int) {
			t.Helper()
			got, err := e.Records.FindAccessToken(ctx, e.hash("access-"+f))
			ac, err2 := e.Records.FindCode(ctx, e.hash("code-pending-"+f))
			recs, err3 := e.Records.ListActive(ctx, e.Users[f[0]-'a'])
			if err := errors.Join(err, err2, err3); err != nil {
				t.Fatal(err)
			}
			return got == nil, ac == nil, countTagged(recs, e.Tag)
		}
		if access, code, consents := gone("a"); !access || !code || consents != 0 {
			t.Errorf("没清干净: 访问令牌没了 %v, 授权码没了 %v, 剩 %d 条允许", access, code, consents)
		}
		if access, code, consents := gone("b"); access || code || consents != 2 {
			t.Errorf("波及了别人: %v %v %d", access, code, consents)
		}
	})
}

func runMCPParked(t *testing.T, newEnv NewMCPEnv) {
	ctx := context.Background()
	t.Run("停车的请求: 原样取回, 过期的随授权码一起清理", func(t *testing.T) {
		e := newEnv(t)
		long := "/connect/authorize?client_id=" + e.Tag + "&state=%E4%B8%AD"
		for len(long) < store.MaxParkedRequestBytes {
			long += "x"
		}
		cutoff := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
		for _, r := range []*store.ParkedRequest{
			{HandleHash: e.hash("long"), Request: long, ExpiresAt: thisSecond().Add(time.Minute)},
			{HandleHash: e.hash("old"), Request: "/x?" + e.Tag, ExpiresAt: cutoff.Add(-time.Second)},
			{HandleHash: e.hash("edge"), Request: "/x?" + e.Tag, ExpiresAt: cutoff},
		} {
			if err := e.Records.ParkRequest(ctx, r); err != nil {
				t.Fatal(err)
			}
			got, err := e.Records.FindParkedRequest(ctx, r.HandleHash)
			if err != nil || got == nil || got.Request != r.Request || !got.ExpiresAt.Equal(r.ExpiresAt) || got.HandleHash != r.HandleHash {
				t.Fatalf("取回的不一样: %+v (%v)", got, err)
			}
		}
		if err := e.Records.ParkRequest(ctx, &store.ParkedRequest{HandleHash: e.hash("long"), Request: "/y", ExpiresAt: thisSecond()}); err == nil {
			t.Error("同一句柄登记第二次应出错")
		}
		if got, err := e.Records.FindParkedRequest(ctx, e.hash("none")); got != nil || err != nil {
			t.Errorf("不存在的: %+v (%v)", got, err)
		}
		if _, _, err := e.Records.PurgeExpired(ctx, op.PurgeCutoffs{CodesExpired: cutoff, RefreshFamiliesStarted: cutoff, UndatedRefreshesExpired: cutoff}); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]bool{"long": true, "old": false, "edge": true} {
			if got, err := e.Records.FindParkedRequest(ctx, e.hash(name)); err != nil || (got != nil) != want {
				t.Errorf("清理之后 %s: 还在 %v, 期望 %v (%v)", name, got != nil, want, err)
			}
		}
	})
}
