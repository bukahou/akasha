package optest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// RunClientExpirer 另外实现了 op.ClientExpirer 的存储跑这一组。用例写入的行, client_id 都以 Env.Tag 开头 (不只是它本身),
// 清理时按前缀删。
func RunClientExpirer(t *testing.T, newEnv NewEnv) {
	t.Run("ExpireClient: 只作废这个 client 名下的, 不论哪个用户、哪个资源", func(t *testing.T) {
		ctx := context.Background()
		e := newEnv(t)
		checkUsers(t, e.Users)
		expirer, ok := e.Store.Records.(op.ClientExpirer)
		if !ok {
			t.Fatalf("%T 没有实现 op.ClientExpirer", e.Store.Records)
		}
		type grant struct{ code, refresh string }
		seed := func(name, clientID string, user account.UserID, resource string) grant {
			t.Helper()
			g := grant{code: e.Tag + "-code-" + name, refresh: e.Tag + "-refresh-" + name}
			started, expires := AuthTime, time.Now().Add(time.Hour)
			if err := e.Store.InsertRefresh(ctx, &op.RefreshToken{TokenHash: op.HashOpaque(g.refresh), FamilyID: "f-" + name, UserID: user,
				ClientID: clientID, ExpiresAt: expires, FamilyStartedAt: &started, Resource: resource}); err != nil {
				t.Fatal(err)
			}
			if err := e.Store.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque(g.code), ClientID: clientID, UserID: user,
				RedirectURI: "https://app.example.test/cb", PKCEChallenge: "c", ExpiresAt: expires, Resource: resource}); err != nil {
				t.Fatal(err)
			}
			return g
		}
		gone := []grant{
			seed("mine", e.Tag+"-app", e.Users[0], "https://api.example.test/mcp"),
			seed("login", e.Tag+"-app", e.Users[0], ""),
			seed("other-user", e.Tag+"-app", e.Users[1], "https://api.example.test/mcp"),
		}
		kept := seed("case", e.Tag+"-APP", e.Users[0], "https://api.example.test/mcp") // 编号只差大小写的是另一个

		if n, err := expirer.ExpireClient(ctx, e.Tag+"-app", time.Now()); err != nil || n != 3 {
			t.Fatalf("作废了 %d 条 refresh (%v), 期望 3 (授权码不计)", n, err)
		}
		for _, g := range gone {
			if _, err := e.Store.ConsumeRefresh(ctx, g.refresh, AcceptRefresh); !errors.Is(err, op.ErrRefreshInvalid) {
				t.Errorf("%s: %v, 期望 op.ErrRefreshInvalid (不是重放)", g.refresh, err)
			}
			if _, err := e.Store.ConsumeCode(ctx, g.code, AcceptCode); !errors.Is(err, op.ErrCodeInvalid) {
				t.Errorf("%s: %v, 期望 op.ErrCodeInvalid", g.code, err)
			}
		}
		if n, err := expirer.ExpireClient(ctx, e.Tag+"-app", time.Now()); err != nil || n != 0 {
			t.Errorf("再来一次: %d 条 (%v), 期望 0", n, err)
		}
		// 钟慢的一方拿着更早的「现在」来续期, 也写不成
		slow := seed("slow", e.Tag+"-app", e.Users[0], "")
		if _, err := expirer.ExpireClient(ctx, e.Tag+"-app", op.EndedAt); err != nil {
			t.Fatal(err)
		}
		if won, err := e.Store.RotateRefresh(ctx, op.HashOpaque(slow.refresh), time.Now().Add(-time.Hour), nil); err != nil || won {
			t.Errorf("作废之后续期: %v (%v), 期望没换上", won, err)
		}
		e.MustConsumeRefresh(t, kept.refresh, "别的 client 的 refresh")
		if _, err := e.Store.ConsumeCode(ctx, kept.code, AcceptCode); err != nil {
			t.Errorf("别的 client 的授权码: %v", err)
		}
	})
}
