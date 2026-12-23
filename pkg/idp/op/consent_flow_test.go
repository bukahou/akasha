package op

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
)

// 授权前要不要问用户 (needsConsent) 与同意页回来之后 (ApproveAuthorize)。
// 同意页本身在 consent 包; 这里用一个记录调用的替身。

// fakeGate ConsentGate 的替身: granted 决定 Granted 的答案, Ask 只记下被问了。
type fakeGate struct {
	mu      sync.Mutex
	granted bool
	err     error
	asked   []string // 被送去同意页的 next
	checked int      // Granted 被调用的次数
}

func (g *fakeGate) Granted(context.Context, account.UserID, string, string, string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checked++
	return g.granted, g.err
}

func (g *fakeGate) Ask(w http.ResponseWriter, r *http.Request, next string, _ account.UserID, _ time.Time) error {
	g.mu.Lock()
	g.asked = append(g.asked, next)
	g.mu.Unlock()
	http.Redirect(w, r, "/consent?ticket=0000000000000000", http.StatusFound)
	return nil
}

// thirdParty 没标 skip_consent 的客户端: 一个 https 回调, 一个本机回调。
var thirdParty = flowClient{
	id: "third-party", secret: "third-party-secret",
	redirects: []string{"https://tp.example.test/cb", "http://127.0.0.1:0/cb",
		"http://127.0.0.1/" + strings.Repeat("c", client.MaxRedirectURILength-len("http://127.0.0.1/"))}, // 正好到上限
}

type consentFixture struct {
	*resourceFixture
	gate *fakeGate
}

func newConsentFixture(t *testing.T, gate ConsentGate) *consentFixture {
	t.Helper()
	rf := newResourceFixture(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(thirdParty.secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	trusted := flowClientRegistry(t)
	var entries []client.Client
	for _, id := range []string{appA.id, appB.id, appC.id, mcpClient.id} {
		c, err := trusted.FindByClientID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, *c)
	}
	entries = append(entries, client.Client{
		ClientID: thirdParty.id, ClientType: client.TypeConfidential, SecretHash: string(hash),
		Name: "Third Party", RedirectURIs: thirdParty.redirects,
	})
	clients := writeClients(t, entries)
	rf.handler = newTestHandler(t, HandlerDeps{
		Login:   testLoginLinks(),
		Service: rf.handler.svc, Clients: clients, Resources: rf.resources,
		Verifier: testVerifier{}, Consent: gate, Issuer: testIssuer,
	})
	rf.mux = http.NewServeMux()
	rf.handler.Register(rf.mux)
	fg, _ := gate.(*fakeGate)
	return &consentFixture{resourceFixture: rf, gate: fg}
}

// approve 用户在同意页点了允许之后, 同意页调的那一步。
func (f *flowFixture) approve(w http.ResponseWriter, next string, userID account.UserID) {
	f.handler.ApproveAuthorize(w, httptest.NewRequest(http.MethodPost, "/consent", nil), next, userID, time.Now())
}

// complete 走到上游认证完成, 返回 CompleteAuthorize 的响应。
func (f *consentFixture) complete(t *testing.T, q map[string][]string) *httptest.ResponseRecorder {
	t.Helper()
	w := f.authorize(q)
	next := locationOf(t, w).Query().Get("next")
	if next == "" {
		t.Fatalf("/authorize 没有停车: %d %s", w.Code, w.Header().Get("Location"))
	}
	cw := httptest.NewRecorder()
	f.handler.CompleteAuthorize(cw, httptest.NewRequest(http.MethodGet, "/federation/example/callback", nil), next, f.user.ID)
	return cw
}

func wentToConsent(t *testing.T, w *httptest.ResponseRecorder) bool {
	t.Helper()
	return w.Code == http.StatusFound && locationOf(t, w).Path == "/consent"
}

func gotCode(t *testing.T, w *httptest.ResponseRecorder) bool {
	t.Helper()
	return w.Code == http.StatusFound && locationOf(t, w).Query().Get("code") != ""
}

// TestConsent_谁要问 ⭐ 问不问的规则。
func TestConsent_谁要问(t *testing.T) {
	t.Run("标了 skip_consent 的客户端不问, 也不查同意记录", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{})
		if w := f.complete(t, authorizeQuery(appA, appA.redirect(), verifierA)); !gotCode(t, w) {
			t.Errorf("可信客户端没有直接拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
		}
		if f.gate.checked != 0 || len(f.gate.asked) != 0 {
			t.Errorf("可信客户端查了同意 %d 次、问了 %d 次", f.gate.checked, len(f.gate.asked))
		}
	})
	t.Run("没同意过: 去同意页, 不签码", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{granted: false})
		q := authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)
		if w := f.complete(t, q); !wentToConsent(t, w) {
			t.Fatalf("没同意过却没去同意页: %d %s", w.Code, w.Header().Get("Location"))
		}
		if len(f.gate.asked) != 1 || f.gate.asked[0] != "/authorize?"+q.Encode() {
			t.Errorf("交给同意页的停车请求不对: %v", f.gate.asked)
		}
		if n := len(f.store.codes); n != 0 {
			t.Errorf("还没同意就签了 %d 张授权码", n)
		}
	})
	t.Run("同意过 (https 回调): 不再问, 直接签码", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{granted: true})
		if w := f.complete(t, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)); !gotCode(t, w) {
			t.Errorf("同意过却没拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
		}
		if len(f.gate.asked) != 0 {
			t.Error("同意过还是问了")
		}
	})
	t.Run("回调到本机: 同意过也问 (RFC 8252 §8.6)", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{granted: true})
		local := strings.Replace(thirdParty.redirects[1], ":0/", ":53682/", 1)
		if w := f.complete(t, authorizeQuery(thirdParty, local, verifierA)); !wentToConsent(t, w) {
			t.Errorf("本机回调没有去同意页: %d %s", w.Code, w.Header().Get("Location"))
		}
	})
	t.Run("prompt=consent: 同意过也问", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{granted: true})
		q := authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)
		q.Set("prompt", "consent")
		if w := f.complete(t, q); !wentToConsent(t, w) {
			t.Errorf("prompt=consent 没有去同意页: %d %s", w.Code, w.Header().Get("Location"))
		}
	})
	t.Run("查同意记录出错: 不签码", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{err: context.DeadlineExceeded})
		w := f.complete(t, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA))
		mustRedirectError(t, w, "/cb", ErrCodeServerError, "state-123")
	})
	t.Run("没装配同意页: 没标 skip_consent 的客户端授权失败, 不跳过同意", func(t *testing.T) {
		f := newConsentFixture(t, nil)
		w := f.complete(t, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA))
		if gotCode(t, w) {
			t.Error("没有同意页却签了码")
		}
		// 对照: 可信客户端照常
		if w := f.complete(t, authorizeQuery(appA, appA.redirect(), verifierA)); !gotCode(t, w) {
			t.Error("没装配同意页时可信客户端也失败了")
		}
	})
}

// TestConsent_免同意的生效范围 ⭐ 标了 skip_consent 的客户端只在两种情况下不问: 普通登录
// (不带资源), 与资源的 sector 就是它自己的 client_id。申请别的应用的资源按没标处理:
// 没同意过就问, 同意过沿用。
func TestConsent_免同意的生效范围(t *testing.T) {
	// appA 的 client_id 是资源 A (resAPI) 的 sector; 资源 B (resBare) 的 sector 是 appB
	t.Run("普通登录: 不问", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{})
		if w := f.complete(t, authorizeQuery(appA, appA.redirect(), verifierA)); !gotCode(t, w) {
			t.Errorf("可信客户端登录没有直接拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
		}
		if f.gate.checked != 0 || len(f.gate.asked) != 0 {
			t.Errorf("可信客户端登录查了同意 %d 次、问了 %d 次", f.gate.checked, len(f.gate.asked))
		}
	})
	t.Run("申请自己 sector 的资源: 不问", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{})
		if w := f.complete(t, resourceQuery(appA, appA.redirect(), verifierA, resAPI, "")); !gotCode(t, w) {
			t.Errorf("访问自己的资源没有直接拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
		}
		if f.gate.checked != 0 || len(f.gate.asked) != 0 {
			t.Errorf("访问自己的资源查了同意 %d 次、问了 %d 次", f.gate.checked, len(f.gate.asked))
		}
	})
	t.Run("申请别的应用的资源: 没同意过就去同意页", func(t *testing.T) {
		for name, c := range map[string]flowClient{"另一个登录客户端": appA, "资源 sector 之外的公开客户端": mcpClient} {
			res := resBare
			if c.id == mcpClient.id {
				res = resAPI
			}
			f := newConsentFixture(t, &fakeGate{granted: false})
			w := f.complete(t, resourceQuery(c, c.redirect(), verifierA, res, ""))
			if !wentToConsent(t, w) {
				t.Errorf("%s 申请别的应用的资源没去同意页: %d %s", name, w.Code, w.Header().Get("Location"))
			}
			if n := len(f.store.codes); n != 0 {
				t.Errorf("%s: 还没同意就签了 %d 张授权码", name, n)
			}
		}
	})
	t.Run("申请别的应用的资源: 同意过沿用, 不再问", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{granted: true})
		if w := f.complete(t, resourceQuery(appA, appA.redirect(), verifierA, resBare, "")); !gotCode(t, w) {
			t.Errorf("同意过却没拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
		}
		if f.gate.checked != 1 || len(f.gate.asked) != 0 {
			t.Errorf("查了同意 %d 次、问了 %d 次, 期望查 1 次、不问", f.gate.checked, len(f.gate.asked))
		}
	})
	t.Run("申请别的应用的资源且没装配同意页: 授权失败", func(t *testing.T) {
		f := newConsentFixture(t, nil)
		if w := f.complete(t, resourceQuery(appA, appA.redirect(), verifierA, resBare, "")); gotCode(t, w) {
			t.Error("没有同意页却给别的应用的资源签了码")
		}
		// 对照: 自己 sector 的资源照常
		if w := f.complete(t, resourceQuery(appA, appA.redirect(), verifierA, resAPI, "")); !gotCode(t, w) {
			t.Error("没装配同意页时访问自己的资源也失败了")
		}
	})
}

// TestConsent_允许之后签码 同意页调 ApproveAuthorize: 重新校验停车请求, 签码并回跳。
func TestConsent_允许之后签码(t *testing.T) {
	f := newConsentFixture(t, &fakeGate{})
	q := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, "")
	q.Set("client_id", thirdParty.id)
	q.Set("redirect_uri", thirdParty.redirect())
	next := "/authorize?" + q.Encode()

	w := httptest.NewRecorder()
	f.approve(w, next, f.user.ID)
	if !gotCode(t, w) {
		t.Fatalf("允许之后没拿到授权码: %d %s", w.Code, w.Header().Get("Location"))
	}
	code := locationOf(t, w).Query().Get("code")
	stored := f.store.codes[HashOpaque(code)]
	if stored == nil || stored.Resource != resAPI || stored.Scope != "api.read api.write" || stored.ClientID != thirdParty.id {
		t.Errorf("签出的授权码记录不对: %+v", stored)
	}

	// 期间资源被删: 不签, 按规范回投 invalid_target
	f.resources.reg = loadTestResources(t, "resources:\n  - resource: "+resBare+"\n    name: B\n    sector: other-app\n", flowClientRegistry(t))
	w = httptest.NewRecorder()
	f.approve(w, next, f.user.ID)
	if gotCode(t, w) || locationOf(t, w).Query().Get("error") != ErrCodeInvalidTarget {
		t.Errorf("资源删掉后允许: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// TestDescribeAuthorize 同意页看到的内容: 客户端、资源、范围与说明、回跳地址、当前账号;
// 留痕用的 sub 是应用会看到的那个; 不含任何内部标识。
func TestDescribeAuthorize(t *testing.T) {
	f := newConsentFixture(t, &fakeGate{})
	ctx := t.Context()

	q := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, "api.read openid")
	q.Set("client_id", thirdParty.id)
	q.Set("redirect_uri", thirdParty.redirect())
	q.Set("ui_locales", "ja")
	p, err := f.handler.DescribeAuthorize(ctx, "/authorize?"+q.Encode(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientID != thirdParty.id || p.ClientName != "Third Party" || p.Resource != resAPI ||
		p.ResourceName != "Example API" || p.Scope != "api.read" || p.RedirectURI != thirdParty.redirect() ||
		p.LocalRedirect || p.UILocales != "ja" {
		t.Errorf("整理结果不对: %+v", p)
	}
	if len(p.Scopes) != 1 || p.Scopes[0].Name != "api.read" {
		t.Errorf("范围列表 = %+v", p.Scopes)
	}
	if p.Subject != PairwiseSub(appA.id, f.user.InternalID, flowSalt) {
		t.Error("留痕的 sub 不是资源 sector 下的那个")
	}
	if p.AccountLabel != "Some One (someone@example.test)" {
		t.Errorf("当前账号 = %q", p.AccountLabel)
	}
	for _, v := range []string{p.AccountLabel, p.ClientName, p.Subject} {
		if strings.Contains(v, f.user.InternalID) {
			t.Error("整理结果里出现了 internal_id")
		}
	}

	// 登录请求: 只列身份类范围; 回调到本机标出来
	lq := authorizeQuery(thirdParty, strings.Replace(thirdParty.redirects[1], ":0/", ":4000/", 1), verifierA)
	lq.Set("scope", "openid email something")
	lp, err := f.handler.DescribeAuthorize(ctx, "/authorize?"+lq.Encode(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range lp.Scopes {
		names = append(names, s.Name)
	}
	if strings.Join(names, " ") != "openid email" || !lp.LocalRedirect || lp.Resource != "" {
		t.Errorf("登录请求的整理结果: %+v", lp)
	}
	if lp.Subject != PairwiseSub(thirdParty.id, f.user.InternalID, flowSalt) {
		t.Error("登录请求留痕的 sub 不是这个客户端的")
	}

	// 失效的请求、不可用的用户: 报错
	if _, err := f.handler.DescribeAuthorize(ctx, "/authorize?client_id=ghost", f.user.ID); err == nil {
		t.Error("失效的请求没报错")
	}
	f.users.setEnabled(f.user.ID, false)
	if _, err := f.handler.DescribeAuthorize(ctx, "/authorize?"+q.Encode(), f.user.ID); err == nil {
		t.Error("封禁的用户没报错")
	}
}

// TestExpireGrant_内存 撤销同意时作废 (用户, client, 资源) 的 refresh; 别的不动。
// (真实库的同一组断言在契约测试里)
func TestExpireGrant_撤销后刷新被拒且不算重放(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	other := f.loginAndExchange(t, appA, f.user.ID)

	n, err := f.store.ExpireGrant(t.Context(), f.user.ID, mcpClient.id, resAPI, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("作废了 %d 条 (%v), 期望 1", n, err)
	}
	mustTokenError(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil), http.StatusBadRequest, "invalid_grant", "撤销后刷新")
	// 不是重放: 它所在的家族没被标成已吊销 (重放才连坐)
	for _, rt := range f.store.refreshes {
		if rt.Revoked && rt.ClientID == mcpClient.id {
			t.Error("撤销同意被当成了重放 (refresh 被标成已吊销)")
		}
	}
	// 对照: 别的授权不受影响
	mustTokenSet(t, f.token(refreshForm(other.RefreshToken), &appA))
}
