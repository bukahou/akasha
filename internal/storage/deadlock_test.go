package storage_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// deadlockError 与 go-sql-driver/mysql 的 *MySQLError 同形 (错误号在导出的字段 Number 上)。
type deadlockError struct{ Number uint16 }

func (e *deadlockError) Error() string {
	return fmt.Sprintf("Error %d: 测试注入的死锁", e.Number)
}

// failWrites 在 db 上登记钩子: 调用返回的函数之后, 接下来的 times 次 on (如 "create refresh_tokens") 被选成死锁的牺牲者。
// 真的死锁摆不出「存储这一边当牺牲者」的次序 (TiDB), 所以注入; 数据库报的就是这个错误号。
func failWrites(t *testing.T, db *gorm.DB) (arm func(on string, times int)) {
	t.Helper()
	target, left := "", 0
	victim := func(kind string) func(*gorm.DB) {
		return func(tx *gorm.DB) {
			if left > 0 && kind+" "+tx.Statement.Table == target {
				left--
				_ = tx.AddError(&deadlockError{Number: 1213})
			}
		}
	}
	const name = "akasha_test:deadlock"
	if err := errors.Join(
		db.Callback().Create().Before("gorm:create").Register(name, victim("create")),
		db.Callback().Update().Before("gorm:update").Register(name, victim("update")),
		db.Callback().Delete().Before("gorm:delete").Register(name, victim("delete")),
	); err != nil {
		t.Fatalf("登记故障钩子失败: %v", err)
	}
	return func(on string, times int) { target, left = on, times }
}

// 写被选成死锁的牺牲者时重来一次, 结果与没撞上时相同; 又撞上一次就把错误交回去 —— 撤销没做成不能当成做完了。
func TestWrites_死锁重来一次再失败就报出来(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	grants, consents, accounts := storage.NewGrantStore(db), storage.NewConsentStore(db), storage.NewAccountStore(db)
	arm := failWrites(t, db)
	ctx := context.Background()
	const user = account.UserID("7")
	seq := 0
	// 每次造一套新的: 一张授权码、一条链上的 refresh、一条同意
	type rows struct{ code, refresh, family, client string }
	seed := func(t *testing.T) rows {
		t.Helper()
		seq++
		r := rows{op.HashOpaque(fmt.Sprint("code", seq)), op.HashOpaque(fmt.Sprint("refresh", seq)), op.HashOpaque(fmt.Sprint("family", seq)), fmt.Sprint("client-", seq)}
		later, started := time.Now().Add(time.Hour), time.Now()
		if err := errors.Join(
			grants.InsertCode(ctx, &op.AuthCode{CodeHash: r.code, ClientID: r.client, UserID: user, RedirectURI: "https://app.example.test/cb", PKCEChallenge: "c", ExpiresAt: later}),
			optest.SeedRefresh(ctx, grants, &op.RefreshToken{TokenHash: r.refresh, FamilyID: r.family, ClientID: r.client, UserID: user, ExpiresAt: later, FamilyStartedAt: &started}),
			consents.Insert(ctx, &consent.Record{UserID: user, ClientID: r.client, Scope: "openid", CreatedAt: started}),
		); err != nil {
			t.Fatal(err)
		}
		return r
	}
	next := func(r rows) *op.RefreshToken {
		started := time.Now()
		return &op.RefreshToken{TokenHash: op.HashOpaque("next" + r.refresh), FamilyID: r.family, ClientID: r.client, UserID: user, ExpiresAt: started.Add(time.Hour), FamilyStartedAt: &started}
	}
	count := func(ok bool, err error) (int64, error) {
		if ok {
			return 1, err
		}
		return 0, err
	}
	// on: 事务里的最后一步撞上 —— 前面做过的事要跟着回滚, 不能留到重来的那一次
	for name, c := range map[string]struct {
		on    string
		write func(r rows) (int64, error)
	}{
		"ExchangeCode":  {"create refresh_tokens", func(r rows) (int64, error) { return count(grants.ExchangeCode(ctx, r.code, time.Now(), next(r))) }},
		"RotateRefresh": {"create refresh_tokens", func(r rows) (int64, error) { return count(grants.RotateRefresh(ctx, r.refresh, time.Now(), next(r))) }},
		"RevokeFamily":  {"update refresh_tokens", func(r rows) (int64, error) { return grants.RevokeFamily(ctx, r.family) }},
		"ExpireFamily":  {"update refresh_tokens", func(r rows) (int64, error) { return grants.ExpireFamily(ctx, r.family, time.Now()) }},
		"ExpireRefresh": {"update refresh_tokens", func(r rows) (int64, error) { return grants.ExpireRefresh(ctx, r.refresh, time.Now()) }},
		"ExpireGrant":   {"update refresh_tokens", func(r rows) (int64, error) { return grants.ExpireGrant(ctx, user, r.client, "", time.Now()) }},
		"RevokeActive": {"update consents", func(r rows) (int64, error) {
			ids, err := consents.RevokeActive(ctx, user, r.client, "", time.Now())
			return int64(len(ids)), err
		}},
		"CreateUserWithIdentity": {"create federated_identities", func(r rows) (int64, error) {
			u := &account.User{InternalID: r.code, Username: r.client, Enabled: true}
			err := accounts.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: r.client})
			return count(u.ID != "", err)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := seed(t)
			arm(c.on, 1)
			if n, err := c.write(r); err != nil || n != 1 {
				t.Errorf("撞上一次: (%d, %v), 期望重来之后做成 1 条", n, err)
			}
			r = seed(t)
			arm(c.on, 2)
			n, err := c.write(r)
			arm("", 0)
			var victim *deadlockError
			if !errors.As(err, &victim) || n != 0 {
				t.Errorf("连着撞上两次: (%d, %v), 期望把错误交回去", n, err)
			}
			// 没做成的那一次什么都没留下: 再来一次照样成
			if n, err := c.write(r); err != nil || n != 1 {
				t.Errorf("之后再来: (%d, %v)", n, err)
			}
		})
	}
	t.Run("PurgeExpired", func(t *testing.T) {
		seed(t)
		future := time.Now().Add(1000 * time.Hour)
		cutoffs := op.PurgeCutoffs{CodesExpired: future, RefreshFamiliesStarted: future, UndatedRefreshesExpired: future}
		arm("delete auth_codes", 2)
		codes, _, err := grants.PurgeExpired(ctx, cutoffs)
		if err == nil || codes != 0 {
			t.Errorf("连着撞上两次: 删了 %d 条 (%v), 期望把错误交回去", codes, err)
		}
		arm("delete auth_codes", 1)
		if codes, refreshes, err := grants.PurgeExpired(ctx, cutoffs); err != nil || codes == 0 || refreshes == 0 {
			t.Errorf("撞上一次: 删了 %d 与 %d 条 (%v)", codes, refreshes, err)
		}
	})
}
