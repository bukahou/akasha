package op

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// 存储出故障、或核对与消费之间被别的请求抢先时的行为。
//
// "查失败"与"查不到"必须分开: 混在一起时, 数据库一抖, 本该回 500 的请求回成
// 400 invalid_grant (下游以为是凭证的问题, 把用户踢去重新登录), 重放判定也被跳过。

// errInjected 测试注入的数据库故障。
var errInjected = errors.New("注入的数据库故障")

// faultyGrantStore 可以让读写返回故障的内存存储 (测试专用): consumeErr 让兑换与刷新时
// 读取凭证的那一步出错。
type faultyGrantStore struct {
	*MemoryRecords
	consumeErr, settleErr error
	failInsertCode        bool
}

func (f *faultyGrantStore) InsertCode(ctx context.Context, ac *AuthCode) error {
	if f.failInsertCode {
		return errInjected
	}
	return f.MemoryRecords.InsertCode(ctx, ac)
}

func (f *faultyGrantStore) FindCode(ctx context.Context, codeHash string) (*AuthCode, error) {
	if f.consumeErr != nil {
		return nil, f.consumeErr
	}
	return f.MemoryRecords.FindCode(ctx, codeHash)
}

func (f *faultyGrantStore) FindRefresh(ctx context.Context, tokenHash string) (*RefreshToken, error) {
	if f.consumeErr != nil {
		return nil, f.consumeErr
	}
	return f.MemoryRecords.FindRefresh(ctx, tokenHash)
}

func (f *faultyGrantStore) ExchangeCode(ctx context.Context, codeHash string, now time.Time, next *RefreshToken) (bool, error) {
	if f.settleErr != nil {
		return false, f.settleErr
	}
	return f.MemoryRecords.ExchangeCode(ctx, codeHash, now, next)
}

// TestToken_存储故障回500 存储出错是服务端故障: 500 server_error, 不是 400 invalid_grant
// (那会让下游把用户踢去重新登录, 而不是稍后重试)。
func TestToken_存储故障回500(t *testing.T) {
	store := &faultyGrantStore{MemoryRecords: NewMemoryRecords()}
	f := newFlowFixtureWith(t, store)
	ts := f.loginAndExchange(t, appA, f.user.ID) // 对照: 存储正常时兑换成功
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)

	store.consumeErr = errInjected
	mustTokenError(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), http.StatusInternalServerError, "server_error", "兑换时读存储出错")
	mustTokenError(t, f.token(refreshForm(ts.RefreshToken), &appA), http.StatusInternalServerError, "server_error", "刷新时读存储出错")

	store.consumeErr, store.settleErr = nil, errInjected
	mustTokenError(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), http.StatusInternalServerError, "server_error", "落定 (写 refresh) 出错")
}
