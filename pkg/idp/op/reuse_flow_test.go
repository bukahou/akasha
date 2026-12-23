package op

import (
	"bytes"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// 续期的重用宽限在 /token 上的样子 (判定与存储合起来的语义见 optest)。

// withReuse 给这套装置开重用宽限。
func (f *flowFixture) withReuse(t *testing.T, grace time.Duration) {
	t.Helper()
	reuse, err := NewRefreshReuse(grace, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.handler.svc.grants.reuse = reuse
}

func TestRefreshReuse_同时续期都拿到同一张之后都不掉线(t *testing.T) {
	store := NewMemoryRecords()
	f := newFlowFixtureWith(t, store)
	f.withReuse(t, 10*time.Second)
	token := f.loginAndExchange(t, appA, f.user.ID).RefreshToken
	for round := range 3 {
		var wg sync.WaitGroup
		got := make([]*httptest.ResponseRecorder, 6)
		for i := range got {
			wg.Go(func() { got[i] = f.token(refreshForm(token), &appA) })
		}
		wg.Wait()
		first := mustTokenSet(t, got[0])
		for i, w := range got[1:] {
			ts := mustTokenSet(t, w)
			if ts.RefreshToken != first.RefreshToken {
				t.Fatalf("第 %d 轮: 第 %d 个请求拿到另一张 refresh: 两边只有一张算数, 另一张再来整组作废", round, i+1)
			}
			if ts.AccessToken == first.AccessToken {
				t.Error("两次交出了同一张访问令牌, 期望各签一张")
			}
		}
		token = first.RefreshToken
	}
	if n := activeRefreshes(store); n != 1 {
		t.Errorf("同一条链上有 %d 张可用的 refresh, 期望 1", n)
	}
}

func TestRefreshReuse_没开时同时续期照旧是重放(t *testing.T) {
	f := newFlowFixture(t)
	token := f.loginAndExchange(t, appA, f.user.ID).RefreshToken
	next := mustTokenSet(t, f.token(refreshForm(token), &appA)).RefreshToken
	mustInvalidGrant(t, f.token(refreshForm(token), &appA), "用过的那一张")
	mustInvalidGrant(t, f.token(refreshForm(next), &appA), "同一组里的下一张")
}

// 宽限只免掉「重放」这一个结论: 别的核对一样都不少。
func TestRefreshReuse_宽限内其余核对照常(t *testing.T) {
	t.Run("别的客户端拿来", func(t *testing.T) {
		f := newFlowFixture(t)
		f.withReuse(t, 10*time.Second)
		token := f.loginAndExchange(t, appA, f.user.ID).RefreshToken
		next := mustTokenSet(t, f.token(refreshForm(token), &appA)).RefreshToken
		mustInvalidGrant(t, f.token(refreshForm(token), &appB), "别的客户端")
		mustInvalidGrant(t, f.token(refreshForm(next), &appA), "用过的凭证出现在别处: 整组作废")
	})
	t.Run("账号停用了", func(t *testing.T) {
		f := newFlowFixture(t)
		f.withReuse(t, 10*time.Second)
		token := f.loginAndExchange(t, appA, f.user.ID).RefreshToken
		mustTokenSet(t, f.token(refreshForm(token), &appA))
		f.users.setEnabled(f.user.ID, false)
		mustInvalidGrant(t, f.token(refreshForm(token), &appA), "停用的账号")
	})
	t.Run("同意撤销了", func(t *testing.T) {
		gate := &fakeGate{granted: true}
		f := newConsentFixture(t, gate)
		f.withReuse(t, 10*time.Second)
		q := resourceQuery(thirdParty, thirdParty.redirect(), verifierA, resAPI, "api.read")
		code := locationOf(t, f.complete(t, q)).Query().Get("code")
		token := mustResourceTokens(t, f.token(resourceExchangeForm(thirdParty, code, verifierA, thirdParty.redirect(), resAPI), &thirdParty)).RefreshToken
		next := mustResourceTokens(t, f.token(resourceRefreshForm(thirdParty, token, resAPI), &thirdParty)).RefreshToken
		if again := mustResourceTokens(t, f.token(resourceRefreshForm(thirdParty, token, resAPI), &thirdParty)).RefreshToken; again != next {
			t.Error("给资源的授权: 宽限内交回了另一张")
		}
		gate.granted = false
		mustInvalidGrant(t, f.token(resourceRefreshForm(thirdParty, token, resAPI), &thirdParty), "同意已撤销")
		gate.granted = true
		mustInvalidGrant(t, f.token(resourceRefreshForm(thirdParty, next, resAPI), &thirdParty), "这一组已作废")
	})
}

func TestNewRefreshReuse(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for name, c := range map[string]struct {
		grace time.Duration
		key   []byte
		ok    bool
	}{
		"不开": {0, nil, true}, "上限": {MaxRefreshReuseGrace, key, true}, "超过上限": {MaxRefreshReuseGrace + time.Second, key, false},
		"负数": {-time.Second, key, false}, "密钥太短": {10 * time.Second, key[:31], false}, "没给密钥": {10 * time.Second, nil, false},
	} {
		r, err := NewRefreshReuse(c.grace, c.key)
		if (err == nil) != c.ok || err != nil && r.grace != 0 {
			t.Errorf("%s: %v (宽限 %v), 期望合法 = %v", name, err, r.grace, c.ok)
		}
	}
	// 交进来的密钥之后被改掉, 不影响已经构造好的
	mine := bytes.Clone(key)
	r, err := NewRefreshReuse(10*time.Second, mine)
	if err != nil {
		t.Fatal(err)
	}
	mine[0] = 9
	if !bytes.Equal(r.key, key) {
		t.Error("改了交进来的切片, 用着的密钥跟着变了")
	}
}
