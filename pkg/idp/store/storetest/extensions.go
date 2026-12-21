package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Run 之外的两组契约: 内置 Engine 的应用要开注销时跑 (存储没实现的功能不跑)。
//   - RunUserGrantEraser: 注销时按用户清协议状态 (store.UserGrantEraser)
//   - RunTombstones: 注销留下的稳定键 (account.StableKeyTombstones)
//
// ⚠️ RunUserGrantEraser 按用户删行、不按标记: 它删 Env.Users[2] 的全部行。库共用时 Users[2] 要是只给契约测试用的编号。

// RunUserGrantEraser 按用户清协议状态: 这个用户的授权码、refresh、同意记录 (含已撤销的)、pairwise 映射全删;
// 别的用户的一行不动; 幂等; 用户编号为空时报错、什么都不删。
// Env.Records 要实现 store.UserGrantEraser。
func RunUserGrantEraser(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()
	eraserOf := func(t *testing.T, e Env) store.UserGrantEraser {
		t.Helper()
		eraser, ok := e.Records.(store.UserGrantEraser)
		if !ok {
			t.Fatalf("%T 没有实现 store.UserGrantEraser", e.Records)
		}
		return eraser
	}
	t.Run("按用户清协议状态: 这个用户的四类行全删, 别人的不动; 再调一次照样成功", func(t *testing.T) {
		e := newEnv(t)
		checkUsers(t, e.Users)
		eraser := eraserOf(t, e)
		gone, kept := e.Users[2], e.Users[0]
		now, later, _ := clock()
		seed := func(user account.UserID, label string) (revokedID int64) {
			e.insertCode(t, op.AuthCode{CodeHash: e.hashOf(label + "-code"), UserID: user, ExpiresAt: later})
			e.insertRefresh(t, op.RefreshToken{TokenHash: e.hashOf(label + "-refresh"), UserID: user, ExpiresAt: later})
			if err := e.Records.RecordPairwiseSub(ctx, e.Tag, label+"-sub", user); err != nil {
				t.Fatal(err)
			}
			for _, client := range []string{e.Tag, e.Tag + "-revoked"} {
				if err := e.Records.Insert(ctx, consentRecord(client, user, now)); err != nil {
					t.Fatal(err)
				}
			}
			ids, err := e.Records.RevokeActive(ctx, user, e.Tag+"-revoked", "", now)
			if err != nil || len(ids) != 1 {
				t.Fatalf("撤销一条同意: (%v, %v)", ids, err)
			}
			return ids[0]
		}
		goneRevoked := seed(gone, "gone")
		seed(kept, "kept")

		if err := eraser.EraseUserGrants(ctx, gone); err != nil {
			t.Fatalf("清协议状态: %v", err)
		}
		if ac, err := e.Records.FindCode(ctx, e.hashOf("gone-code")); ac != nil || err != nil {
			t.Errorf("授权码还在: (%+v, %v)", ac, err)
		}
		if rt, err := e.Records.FindRefresh(ctx, e.hashOf("gone-refresh")); rt != nil || err != nil {
			t.Errorf("refresh 还在: (%+v, %v)", rt, err)
		}
		if u, err := e.Records.LookupPairwiseSub(ctx, e.Tag, "gone-sub"); u != "" || err != nil {
			t.Errorf("pairwise 映射还在: (%q, %v)", u, err)
		}
		if recs, err := e.Records.ListActive(ctx, gone); err != nil || countTagged(recs, e.Tag) != 0 {
			t.Errorf("同意记录还在: (%d 条, %v)", countTagged(recs, e.Tag), err)
		}
		if e.ConsentByID != nil {
			if rec, err := e.ConsentByID(ctx, goneRevoked); rec != nil || err != nil {
				t.Errorf("已撤销的同意记录还在: (%+v, %v) —— 注销时连已撤销的一起删", rec, err)
			}
		} else {
			t.Log("实现方没给 Env.ConsentByID: 跳过「已撤销的同意记录也删」的检查")
		}

		// 别人的一行不动
		e.code(t, e.hashOf("kept-code"))
		e.refresh(t, e.hashOf("kept-refresh"))
		if u, err := e.Records.LookupPairwiseSub(ctx, e.Tag, "kept-sub"); u != kept || err != nil {
			t.Errorf("别人的 pairwise 映射变成 (%q, %v)", u, err)
		}
		if recs, err := e.Records.ListActive(ctx, kept); err != nil || countTagged(recs, e.Tag) != 1 {
			t.Errorf("别人的有效同意记录剩 %d 条 (%v), 期望 1", countTagged(recs, e.Tag), err)
		}

		if err := eraser.EraseUserGrants(ctx, gone); err != nil {
			t.Errorf("再清一次 (已经没有行): %v", err)
		}
	})
	t.Run("按用户清协议状态: 编号为空时报错, 什么都不删", func(t *testing.T) {
		e := newEnv(t)
		checkUsers(t, e.Users)
		_, later, _ := clock()
		e.insertCode(t, op.AuthCode{CodeHash: e.hashOf("code"), UserID: e.Users[0], ExpiresAt: later})
		if err := eraserOf(t, e).EraseUserGrants(ctx, ""); err == nil {
			t.Error("空编号没报错: 不能变成「删掉所有编号为空的行」")
		}
		e.code(t, e.hashOf("code"))
	})
}

// RunTombstones 稳定键的墓碑: 没记过的不在; 记下之后在; 再记一次不报错、不影响别的键。
// Env.Records 要实现 account.StableKeyTombstones。
func RunTombstones(t *testing.T, newEnv NewEnv) {
	t.Run("稳定键的墓碑: 记下之后查得到, 再记一次不报错; 别的键不受影响", func(t *testing.T) {
		ctx := context.Background()
		e := newEnv(t)
		tombs, ok := e.Records.(account.StableKeyTombstones)
		if !ok {
			t.Fatalf("%T 没有实现 account.StableKeyTombstones", e.Records)
		}
		buried := account.StableKeyDigest(e.Tag + "-buried")
		other := account.StableKeyDigest(e.Tag + "-other")
		if in, err := tombs.StableKeyBuried(ctx, buried); in || err != nil {
			t.Fatalf("没记过的键: (%v, %v), 期望 (false, nil)", in, err)
		}
		at := time.Now().Truncate(time.Second)
		for range 2 {
			if err := tombs.BuryStableKey(ctx, buried, at); err != nil {
				t.Fatalf("记下稳定键: %v", err)
			}
		}
		if in, err := tombs.StableKeyBuried(ctx, buried); !in || err != nil {
			t.Errorf("记下之后: (%v, %v), 期望 (true, nil)", in, err)
		}
		if in, err := tombs.StableKeyBuried(ctx, other); in || err != nil {
			t.Errorf("别的键: (%v, %v), 期望 (false, nil)", in, err)
		}
	})
}
