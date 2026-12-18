package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// runUserIDs 用户编号原样存取: 存进去什么, 取回来就是什么 (逐字节), 按它查也查得到。
// 库把编号当不透明的字符串; 偷偷按整数解析、改大小写或规范化写法的实现, 换一种编号形状的应用就会出错。
func runUserIDs(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("用户编号: 取回的与写入的逐字节相同, 按它查得到", func(t *testing.T) {
		e := newEnv(t)
		_, later, _ := clock()
		const res = "https://api.example.test/mcp"
		for i, user := range e.Users {
			name := string(rune('a' + i))

			e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("c-" + name), UserID: user, ExpiresAt: later, Resource: res})
			if got := e.code(t, e.hashOf("c-"+name)).UserID; got != user {
				t.Errorf("授权码取回的用户编号 %q, 写入的是 %q", got, user)
			}
			e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf("r-" + name), FamilyID: "f-" + name + "-" + e.Tag,
				UserID: user, ExpiresAt: later, Resource: res})
			if got := e.refresh(t, e.hashOf("r-"+name)).UserID; got != user {
				t.Errorf("refresh 取回的用户编号 %q, 写入的是 %q", got, user)
			}

			sub := e.hashOf("sub-" + name)
			if err := e.Records.RecordPairwiseSub(ctx, e.Tag, sub, user); err != nil {
				t.Fatalf("登记用户 %q 的 pairwise 映射失败: %v", user, err)
			}
			if got, err := e.Records.LookupPairwiseSub(ctx, e.Tag, sub); err != nil || got != user {
				t.Errorf("反查得到 (%q, %v), 写入的是 %q", got, err, user)
			}

			client := e.Tag + "-" + name
			if err := e.Records.Insert(ctx, &consent.Record{UserID: user, ClientID: client, Scope: "openid", CreatedAt: authTime}); err != nil {
				t.Fatalf("记下用户 %q 的同意失败: %v", user, err)
			}
			recs, err := e.Records.ActiveFor(ctx, user, client, "")
			if err != nil || len(recs) != 1 || recs[0].UserID != user {
				t.Errorf("按用户 %q 查同意: %+v (%v)", user, recs, err)
			}
			all, err := e.Records.ListActive(ctx, user)
			if err != nil || countTagged(all, client) != 1 {
				t.Errorf("按用户 %q 列同意: 本用例的 %d 条 (%v), 期望 1", user, countTagged(all, client), err)
			}
			for _, r := range all {
				if r.UserID != user {
					t.Errorf("按用户 %q 列出了用户 %q 的同意", user, r.UserID)
				}
			}
		}

		// 按编号作废与撤销: 只动这个编号的, 别的编号原样
		now := time.Now().Truncate(time.Second)
		if n, err := e.Records.ExpireGrant(ctx, e.Users[0], e.Tag, res, now); err != nil || n != 1 {
			t.Errorf("按用户 %q 作废: %d 条 (%v), 期望 1", e.Users[0], n, err)
		}
		if rt := e.refresh(t, e.hashOf("r-b")); !rt.ExpiresAt.Equal(later) {
			t.Errorf("作废用户 %q 的授权波及了用户 %q", e.Users[0], e.Users[1])
		}
		if ids, err := e.Records.RevokeActive(ctx, e.Users[1], e.Tag+"-b", "", now); err != nil || len(ids) != 1 {
			t.Errorf("按用户 %q 撤销同意: %v (%v), 期望一行", e.Users[1], ids, err)
		}
	})
}
