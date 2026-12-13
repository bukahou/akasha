// Package consenttest 同意记录存储 (consent.Store) 的契约测试, 只给测试用。
//
// 任何实现都跑同一组断言 (Run): 库里的测试用内存实现跑, akasha 外壳用 GORM 实现对着真实数据库跑。
package consenttest

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/consent"
)

// Run 对 newEnv 造出的存储跑全部契约用例; 每个子测试调一次 newEnv。
// tag 是这个用例独有的标记, client_id 都以它开头 (真实库是共用的开发库)。
func Run(t *testing.T, newEnv func(*testing.T) (consent.Store, string)) {
	ctx := context.Background()
	at := time.Unix(1700000000, 0).UTC()
	const user, other = int64(9_000_001), int64(9_000_002)

	t.Run("记下的同意原样取回, 按先后; 撤销只写时刻, 不删行", func(t *testing.T) {
		s, tag := newEnv(t)
		a := &consent.Record{UserID: user, ClientID: tag + "-a", Resource: "https://api.example.test/mcp", Scope: "api.read", CreatedAt: at}
		b := &consent.Record{UserID: user, ClientID: tag + "-a", Resource: "https://api.example.test/mcp", Scope: "api.read api.write", CreatedAt: at.Add(time.Minute)}
		login := &consent.Record{UserID: user, ClientID: tag + "-b", Resource: "", Scope: "openid email", CreatedAt: at}
		for _, r := range []*consent.Record{a, b, login, {UserID: other, ClientID: tag + "-a", Resource: a.Resource, Scope: "x", CreatedAt: at}} {
			if err := s.Insert(ctx, r); err != nil {
				t.Fatal(err)
			}
			if r.ID == 0 {
				t.Fatal("插入后没有拿到行号")
			}
		}
		got, err := s.ActiveFor(ctx, user, tag+"-a", a.Resource)
		if err != nil || len(got) != 2 || got[0].ID != a.ID || got[1].Scope != b.Scope || !got[0].CreatedAt.Equal(at) {
			t.Fatalf("ActiveFor = %+v (%v)", got, err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-b", ""); len(got) != 1 || got[0].Scope != "openid email" {
			t.Errorf("资源为空的同意: %+v", got)
		}
		if all, _ := s.ListActive(ctx, user); countTagged(all, tag) != 3 {
			t.Errorf("ListActive 拿到 %d 条本用例的, 期望 3", countTagged(all, tag))
		}

		ids, err := s.RevokeActive(ctx, user, tag+"-a", a.Resource, at.Add(time.Hour))
		if err != nil || len(ids) != 2 {
			t.Fatalf("撤销了 %v (%v), 期望两行", ids, err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-a", a.Resource); len(got) != 0 {
			t.Errorf("撤销后还有 %d 条有效", len(got))
		}
		// 别人的、别的客户端的不受影响
		if got, _ := s.ActiveFor(ctx, other, tag+"-a", a.Resource); len(got) != 1 {
			t.Error("撤销波及了别人的同意")
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-b", ""); len(got) != 1 {
			t.Error("撤销波及了别的客户端")
		}
		if all, _ := s.ListActive(ctx, user); countTagged(all, tag) != 1 {
			t.Errorf("撤销后 ListActive 拿到 %d 条本用例的, 期望 1 (已撤销的不列)", countTagged(all, tag))
		}
		// 再撤一次: 没有可撤销的
		if ids, err := s.RevokeActive(ctx, user, tag+"-a", a.Resource, at); err != nil || len(ids) != 0 {
			t.Errorf("再撤一次得到 %v (%v)", ids, err)
		}
		// 再次同意新开一行
		c := &consent.Record{UserID: user, ClientID: tag + "-a", Resource: a.Resource, Scope: "api.read", CreatedAt: at.Add(2 * time.Hour)}
		if err := s.Insert(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-a", a.Resource); len(got) != 1 || got[0].ID != c.ID {
			t.Errorf("再次同意后有效的 = %+v", got)
		}
	})

	t.Run("资源按字面区分: 空串与地址不混", func(t *testing.T) {
		s, tag := newEnv(t)
		if err := s.Insert(ctx, &consent.Record{UserID: user, ClientID: tag, Resource: "", Scope: "openid", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag, "https://api.example.test/mcp"); len(got) != 0 {
			t.Error("登录的同意被当成了资源的同意")
		}
	})
}

func countTagged(recs []consent.Record, tag string) int {
	n := 0
	for _, r := range recs {
		if len(r.ClientID) >= len(tag) && r.ClientID[:len(tag)] == tag {
			n++
		}
	}
	return n
}
