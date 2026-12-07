package op

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage/storagetest"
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
	newEnv := repositoryEnv(db)
	ctx := context.Background()
	later := time.Now().Add(time.Hour)

	// markConsumed / markRevoked 模拟另一个请求在核对与消费之间抢先用掉了凭证
	markConsumed := func(code string) error {
		return db.Model(&AuthCode{}).Where("code_hash = ?", hashOpaque(code)).Update("consumed", true).Error
	}
	markRevoked := func(token string) error {
		return db.Model(&RefreshToken{}).Where("token_hash = ?", hashOpaque(token)).Update("revoked", true).Error
	}

	t.Run("授权码: 读取记录出错时原样返回, 不当成查不到", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later)
		arm()
		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误 —— 报成 ErrCodeInvalid 会让下游以为是凭证的问题", err)
		}
		// 对照: 故障过去之后照常消费 (出错那一次没有动它)
		if _, err := e.store.ConsumeCode(ctx, code, acceptCode); err != nil {
			t.Errorf("故障之后消费失败: %v", err)
		}
	})

	t.Run("授权码: 核对期间被抢先消费, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later)
		family := e.insertRefresh(t, "f", hashOpaque(code), later)
		_, err := e.store.ConsumeCode(ctx, code, func(*AuthCode) error { return markConsumed(code) })
		if !errors.Is(err, ErrCodeReplayed) {
			t.Fatalf("返回 %v, 期望 ErrCodeReplayed", err)
		}
		e.mustBeRevoked(t, family, "它签出的 refresh")
	})

	t.Run("授权码: 被抢先消费后重查出错时原样返回", func(t *testing.T) {
		e := newEnv(t)
		code := e.insertCode(t, "a", later)
		_, err := e.store.ConsumeCode(ctx, code, func(*AuthCode) error {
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
		r := e.insertRefresh(t, "r", "family-"+e.tag, later)
		arm()
		if _, err := e.store.ConsumeRefresh(ctx, r, acceptRefresh); !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误", err)
		}
		e.mustConsumeRefresh(t, r, "故障之后")
	})

	t.Run("refresh: 核对期间被抢先吊销, 判重放并撤销家族", func(t *testing.T) {
		e := newEnv(t)
		r1 := e.insertRefresh(t, "r1", "family-"+e.tag, later)
		r2 := e.insertRefresh(t, "r2", "family-"+e.tag, later)
		_, err := e.store.ConsumeRefresh(ctx, r1, func(*RefreshToken) error { return markRevoked(r1) })
		if !errors.Is(err, ErrRefreshReplayed) {
			t.Fatalf("返回 %v, 期望 ErrRefreshReplayed", err)
		}
		e.mustBeRevoked(t, r2, "同家族的另一张")
	})

	t.Run("refresh: 被抢先吊销后重查出错时原样返回", func(t *testing.T) {
		e := newEnv(t)
		r := e.insertRefresh(t, "r", "family-"+e.tag, later)
		_, err := e.store.ConsumeRefresh(ctx, r, func(*RefreshToken) error {
			err := markRevoked(r)
			arm()
			return err
		})
		if !errors.Is(err, errInjected) {
			t.Fatalf("返回 %v, 期望数据库错误", err)
		}
	})
}

// faultyGrantStore 可以让读写返回故障的内存存储 (测试专用)。
type faultyGrantStore struct {
	*memGrantStore
	consumeErr, insertRefreshErr error
}

func (f *faultyGrantStore) ConsumeCode(ctx context.Context, code string, verify func(*AuthCode) error) (*AuthCode, error) {
	if f.consumeErr != nil {
		return nil, f.consumeErr
	}
	return f.memGrantStore.ConsumeCode(ctx, code, verify)
}

func (f *faultyGrantStore) ConsumeRefresh(ctx context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, error) {
	if f.consumeErr != nil {
		return nil, f.consumeErr
	}
	return f.memGrantStore.ConsumeRefresh(ctx, token, verify)
}

func (f *faultyGrantStore) InsertRefresh(ctx context.Context, rt *RefreshToken) error {
	if f.insertRefreshErr != nil {
		return f.insertRefreshErr
	}
	return f.memGrantStore.InsertRefresh(ctx, rt)
}

// TestToken_存储故障回500 存储出错是服务端故障: 500 server_error, 不是 400 invalid_grant
// (那会让下游把用户踢去重新登录, 而不是稍后重试)。
func TestToken_存储故障回500(t *testing.T) {
	store := &faultyGrantStore{memGrantStore: newMemGrantStore()}
	f := newFlowFixtureWith(t, store)
	ts := f.loginAndExchange(t, appA, f.user.ID) // 对照: 存储正常时兑换成功
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)

	store.consumeErr = errInjected
	mustTokenError(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), http.StatusInternalServerError, "server_error", "兑换时读存储出错")
	mustTokenError(t, f.token(refreshForm(ts.RefreshToken), &appA), http.StatusInternalServerError, "server_error", "刷新时读存储出错")

	store.consumeErr, store.insertRefreshErr = nil, errInjected
	mustTokenError(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), http.StatusInternalServerError, "server_error", "写 refresh 出错")
}
