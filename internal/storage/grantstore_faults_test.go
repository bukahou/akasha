package storage_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// 存储出故障、或核对与消费之间被别的请求抢先时的行为。
//
// "查失败"与"查不到"必须分开: 混在一起时, 数据库一抖, 本该回 500 的请求回成
// 400 invalid_grant (下游以为是凭证的问题, 把用户踢去重新登录), 重放判定也被跳过。

// errInjected 测试注入的数据库故障。
var errInjected = errors.New("注入的数据库故障")

// failNextQuery 在 db 上登记一个钩子: 调用返回的函数之后, 下一条 SELECT 以 errInjected 失败。
// 钩子只挂在这一个连接池上 (storagetest.Open 每次给一个新的)。
func failNextQuery(t *testing.T, db *gorm.DB) (arm func()) {
	t.Helper()
	var armed atomic.Bool
	err := db.Callback().Query().Before("gorm:query").Register("akasha_test:fail_next_query", func(tx *gorm.DB) {
		if armed.CompareAndSwap(true, false) {
			_ = tx.AddError(errInjected)
		}
	})
	if err != nil {
		t.Fatalf("登记故障钩子失败: %v", err)
	}
	return func() { armed.Store(true) }
}

func TestRepository_查询出错与被抢先消费(t *testing.T) {
	db := storagetest.Open(t)
	arm := failNextQuery(t, db)
	newEnv := grantStoreEnv(db)
	ctx := context.Background()
	later := time.Now().Add(time.Hour)

	// markConsumed / markRevoked 模拟另一个请求在核对与消费之间抢先用掉了凭证
	markConsumed := func(code string) error {
		return db.Model(&storage.AuthCodeRow{}).Where("code_hash = ?", op.HashOpaque(code)).Update("consumed", true).Error
	}
	markRevoked := func(token string) error {
		return db.Model(&storage.RefreshTokenRow{}).Where("token_hash = ?", op.HashOpaque(token)).Update("revoked", true).Error
	}

	t.Run("授权码: 读取记录出错时原样返回, 不当成查不到", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later)
		arm()
		if _, err := e.Store.ConsumeCode(ctx, code, optest.AcceptCode); !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误 —— 报成 op.ErrCodeInvalid 会让下游以为是凭证的问题", err)
		}
		// 对照: 故障过去之后照常消费 (出错那一次没有动它)
		if _, err := e.Store.ConsumeCode(ctx, code, optest.AcceptCode); err != nil {
			t.Errorf("故障之后消费失败: %v", err)
		}
	})

	t.Run("授权码: 核对期间被抢先消费, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later)
		family := e.InsertRefresh(t, "f", op.HashOpaque(code), later)
		_, err := e.Store.ConsumeCode(ctx, code, func(*op.AuthCode) error { return markConsumed(code) })
		if !errors.Is(err, op.ErrCodeReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrCodeReplayed", err)
		}
		e.MustBeRevoked(t, family, "它签出的 refresh")
	})

	t.Run("授权码: 被抢先消费后重查出错时原样返回", func(t *testing.T) {
		e := newEnv(t)
		code := e.InsertCode(t, "a", later)
		_, err := e.Store.ConsumeCode(ctx, code, func(*op.AuthCode) error {
			err := markConsumed(code)
			arm()
			return err
		})
		if !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误 —— 查不清就不能判成无效, 也不能跳过重放判定", err)
		}
	})

	t.Run("refresh: 读取记录出错时原样返回, 不当成查不到", func(t *testing.T) {
		e := newEnv(t)
		r := e.InsertRefresh(t, "r", "family-"+e.Tag, later)
		arm()
		if _, err := e.Store.ConsumeRefresh(ctx, r, optest.AcceptRefresh); !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误", err)
		}
		e.MustConsumeRefresh(t, r, "故障之后")
	})

	t.Run("refresh: 核对期间被抢先吊销, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.InsertRefresh(t, "r1", "family-"+e.Tag, later)
		r2 := e.InsertRefresh(t, "r2", "family-"+e.Tag, later)
		_, err := e.Store.ConsumeRefresh(ctx, r1, func(*op.RefreshToken) error { return markRevoked(r1) })
		if !errors.Is(err, op.ErrRefreshReplayed) {
			t.Fatalf("返回 %v, 期望 op.ErrRefreshReplayed", err)
		}
		e.MustBeRevoked(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 被抢先吊销后重查出错时原样返回", func(t *testing.T) {
		e := newEnv(t)
		r := e.InsertRefresh(t, "r", "family-"+e.Tag, later)
		_, err := e.Store.ConsumeRefresh(ctx, r, func(*op.RefreshToken) error {
			err := markRevoked(r)
			arm()
			return err
		})
		if !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误", err)
		}
	})
}
