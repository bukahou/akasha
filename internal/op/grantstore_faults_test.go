package op

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// 存储出故障、或核对与消费之间被别的请求抢先时的行为。
//
// "查失败"与"查不到"必须分开: 混在一起时, 数据库一抖, 本该回 500 的请求回成
// 400 invalid_grant (下游以为是凭证的问题, 把用户踢去重新登录), 重放判定也被跳过。

// errInjected 测试注入的数据库故障。
var errInjected = errors.New("注入的数据库故障")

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
