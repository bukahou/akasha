package op

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 兑换与续期的最后一步 (落定): 作废旧的与登记新的是一个动作, 而且排在最后。
//   - 核对之后、落定之前被别的请求抢先: 判出重放, 组里一张可用的都不剩
//   - 落定之前的任何一步失败: 旧的那张没动, 客户端拿它重试照样成

// interruptedUsers 读用户 (在核对与落定之间) 时插一件事的 UserReader: 插过一次之后就照常。
type interruptedUsers struct {
	UserReader
	during func() error
	fired  atomic.Bool
}

func (u *interruptedUsers) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	if u.during != nil && u.fired.CompareAndSwap(false, true) {
		if err := u.during(); err != nil {
			return nil, err
		}
	}
	return u.UserReader.GetUserByID(ctx, id)
}

// interrupt 下一次读用户时先跑 during。
func (f *flowFixture) interrupt(during func() error) {
	f.handler.svc.users = &interruptedUsers{UserReader: f.users, during: during}
}

// grantCases 两种凭证各走一遍: prepare 交回一张可用的凭证换令牌的请求。
var grantCases = map[string]func(t *testing.T, f *flowFixture) url.Values{
	"授权码": func(t *testing.T, f *flowFixture) url.Values {
		return exchangeForm(f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID), verifierA, appA.redirect())
	},
	"refresh": func(t *testing.T, f *flowFixture) url.Values {
		return refreshForm(f.loginAndExchange(t, appA, f.user.ID).RefreshToken)
	},
}

// activeRefreshes 存着的 refresh 里现在还能用的有几张。
func activeRefreshes(m *MemoryRecords) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, rt := range m.refreshes {
		if !rt.Revoked && rt.ExpiresAt.After(time.Now()) {
			n++
		}
	}
	return n
}

func TestSettle_途中被抢先用掉时组里一张可用的都不剩(t *testing.T) {
	for name, prepare := range grantCases {
		t.Run(name, func(t *testing.T) {
			store := NewMemoryRecords()
			f := newFlowFixtureWith(t, store)
			form := prepare(t, f)
			// 同一张凭证的另一次请求, 在这一次核对完、还没落定时整个跑完
			var other *httptest.ResponseRecorder
			f.interrupt(func() error { other = f.token(form, &appA); return nil })
			first := f.token(form, &appA)

			ok := 0
			for _, w := range []*httptest.ResponseRecorder{first, other} {
				if w.Code == http.StatusOK {
					ok++
				} else {
					mustInvalidGrant(t, w, "抢输的一方")
				}
			}
			if ok != 1 {
				t.Errorf("同一张凭证换成功了 %d 次, 期望 1 次", ok)
			}
			if n := activeRefreshes(store); n != 0 {
				t.Errorf("判出重放之后还有 %d 张可用的 refresh: 途中的那一张漏在作废之外", n)
			}
		})
	}
}

func TestSettle_落定之前失败的用同一张重试能成(t *testing.T) {
	for name, prepare := range grantCases {
		t.Run(name, func(t *testing.T) {
			f := newFlowFixture(t)
			form := prepare(t, f)
			f.interrupt(func() error { return errInjected })
			mustTokenError(t, f.token(form, &appA), http.StatusInternalServerError, "server_error", "读用户失败")
			ts := mustTokenSet(t, f.token(form, &appA))
			// 换到的那一张照常可用: 没有被当成重放连坐
			mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
		})
	}
}

// 用过的 refresh 留到这条链的寿命结束: 对方偷到之后一直在续, 本人隔了一个多月才来, 仍要认得出是重放。
func TestJanitor_链的寿命之内用过的refresh仍认得出重放(t *testing.T) {
	store := NewMemoryRecords()
	f := newFlowFixtureWith(t, store)
	now := time.Now()
	started := now.Add(-40 * 24 * time.Hour)
	put := func(token string, expires time.Time, revoked bool) {
		store.refreshes[HashOpaque(token)] = &RefreshToken{TokenHash: HashOpaque(token), FamilyID: "family", UserID: f.user.ID, ClientID: appA.id,
			Scope: flowScope, ExpiresAt: expires, Revoked: revoked, FamilyStartedAt: &started}
	}
	put("stolen-copy", started.Add(30*24*time.Hour), true)
	put("current", now.Add(20*24*time.Hour), false)
	put("long-gone", started, true)
	store.refreshes[HashOpaque("long-gone")].FamilyStartedAt = new(now.Add(-flowRefreshMaxLifetime - RefreshRetention - time.Hour))
	f.janitor(store).purgeOnce(t.Context())
	if len(store.refreshes) != 2 || store.refreshes[HashOpaque("long-gone")] != nil {
		t.Fatalf("清理之后剩 %d 张, 期望留下寿命之内的那条链 (用过的与当前的), 删掉寿命与保留期都结束了的", len(store.refreshes))
	}

	mustInvalidGrant(t, f.token(refreshForm("stolen-copy"), &appA), "用过的那一张")
	if n := activeRefreshes(store); n != 0 {
		t.Error("用过的 refresh 已被清理, 再来时只当成无效: 对方手里那一张照样能用")
	}
}

func TestRefresh_同意已撤销时拒绝并作废这一组(t *testing.T) {
	gate := &fakeGate{granted: true}
	f := newConsentFixture(t, gate)
	mcp := func(t *testing.T) resourceTokens {
		t.Helper()
		q := resourceQuery(thirdParty, thirdParty.redirect(), verifierA, resAPI, "api.read")
		code := locationOf(t, f.complete(t, q)).Query().Get("code")
		return mustResourceTokens(t, f.token(resourceExchangeForm(thirdParty, code, verifierA, thirdParty.redirect(), resAPI), &thirdParty))
	}
	// 对照: 同意还在, 续期照常
	first := mcp(t)
	next := mustResourceTokens(t, f.token(resourceRefreshForm(thirdParty, first.RefreshToken, resAPI), &thirdParty))

	gate.granted = false
	mustInvalidGrant(t, f.token(resourceRefreshForm(thirdParty, next.RefreshToken, resAPI), &thirdParty), "同意已撤销")
	gate.granted = true
	mustInvalidGrant(t, f.token(resourceRefreshForm(thirdParty, next.RefreshToken, resAPI), &thirdParty), "撤销之后又同意了一次: 之前那一组也已作废")

	t.Run("查同意出错: 500, 令牌没动", func(t *testing.T) {
		ts := mcp(t)
		gate.err = errInjected
		mustTokenError(t, f.token(resourceRefreshForm(thirdParty, ts.RefreshToken, resAPI), &thirdParty), http.StatusInternalServerError, "server_error", "查同意出错")
		gate.err = nil
		mustResourceTokens(t, f.token(resourceRefreshForm(thirdParty, ts.RefreshToken, resAPI), &thirdParty))
	})
	t.Run("免同意的客户端登录: 续期不查同意", func(t *testing.T) {
		gate.granted, gate.checked = false, 0
		ts := f.loginAndExchange(t, appA, f.user.ID)
		mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA))
		if gate.checked != 0 {
			t.Errorf("查了 %d 次同意", gate.checked)
		}
	})
}

func (f *flowFixture) janitor(store ExpiredPurger) *Janitor {
	return NewJanitor(store, flowRefreshMaxLifetime)
}
