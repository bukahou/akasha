package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// consentRecord 一条只是登录的同意 (别的用例要一条同意记录作对照时用)。
func consentRecord(clientID string, userID account.UserID, at time.Time) *consent.Record {
	return &consent.Record{UserID: userID, ClientID: clientID, Scope: "openid", CreatedAt: at}
}

// runConsents 同意记录 (consent.Store)。
func runConsents(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()
	at := time.Unix(1700000000, 0).UTC()

	t.Run("记下的同意原样取回, 按先后; 撤销只写时刻, 不删行", func(t *testing.T) {
		e := newEnv(t)
		s, tag := e.Records, e.Tag
		user, other := e.Users[0], e.Users[1]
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
		checkRevokedRows(t, e, map[int64]*consent.Record{a.ID: a, b.ID: b}, ids, at.Add(time.Hour))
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

	t.Run("同时撤销几次: 每一行恰好由一次撤销交回, 不多记也不漏", func(t *testing.T) {
		for round := range 8 {
			e := newEnv(t)
			want := map[int64]bool{}
			for i := range 3 {
				rec := consentRecord(e.Tag, e.Users[0], at.Add(time.Duration(i)*time.Second))
				if err := e.Records.Insert(ctx, rec); err != nil {
					t.Fatal(err)
				}
				want[rec.ID] = true
			}
			var mu sync.Mutex
			got := map[int64]int{}
			_, errs := race(func() (bool, error) {
				ids, err := e.Records.RevokeActive(ctx, e.Users[0], e.Tag, "", at.Add(time.Hour))
				mu.Lock()
				defer mu.Unlock()
				for _, id := range ids {
					got[id]++
				}
				return len(ids) > 0, err
			})
			if len(errs) != 0 {
				t.Fatalf("第 %d 轮: %v", round, errs)
			}
			for id := range want {
				if got[id] != 1 {
					t.Errorf("第 %d 轮: 行 %d 被交回 %d 次, 期望 1 —— 留痕里同一条撤销记了几遍, 或漏记了", round, id, got[id])
				}
			}
			if len(got) != len(want) {
				t.Errorf("第 %d 轮: 交回了 %d 行, 期望 %d", round, len(got), len(want))
			}
		}
	})

	t.Run("资源按字面区分: 空串与地址不混", func(t *testing.T) {
		e := newEnv(t)
		s, tag, user := e.Records, e.Tag, e.Users[0]
		if err := s.Insert(ctx, &consent.Record{UserID: user, ClientID: tag, Resource: "", Scope: "openid", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag, "https://api.example.test/mcp"); len(got) != 0 {
			t.Error("登录的同意被当成了资源的同意")
		}
	})
}

// checkRevokedRows 撤销之后被撤销的行还在: 只多了撤销时刻, 别的字段与记下时相同 (经 Env.ConsentByID 读)。
func checkRevokedRows(t *testing.T, e Env, inserted map[int64]*consent.Record, revoked []int64, at time.Time) {
	t.Helper()
	if e.ConsentByID == nil {
		t.Log("实现方没给 Env.ConsentByID: 跳过「撤销不删行」的检查")
		return
	}
	for _, id := range revoked {
		want, ok := inserted[id]
		if !ok {
			t.Errorf("撤销交回了不该撤销的行 %d", id)
			continue
		}
		got, err := e.ConsentByID(context.Background(), id)
		if err != nil || got == nil {
			t.Errorf("撤销之后按行号取 %d: (%+v, %v) —— 撤销只写撤销时刻, 不删行", id, got, err)
			continue
		}
		if got.RevokedAt == nil || !got.RevokedAt.Equal(at) {
			t.Errorf("行 %d 的撤销时刻 = %v, 期望 %v", id, got.RevokedAt, at)
		}
		if got.UserID != want.UserID || got.ClientID != want.ClientID || got.Resource != want.Resource ||
			got.Scope != want.Scope || !got.CreatedAt.Equal(want.CreatedAt) {
			t.Errorf("行 %d 撤销之后别的字段变了: %+v, 记下时是 %+v", id, *got, *want)
		}
	}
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
