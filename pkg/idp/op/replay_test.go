package op

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// 判出重放、发现同意已撤销之后的作废: 不随请求中断, 有留痕与通知; 兑换与续期核对同意。

// disconnecting 在判定的那一刻 (读出那张凭证之后) 断开请求的存储。真的数据库上, 断开之后再用请求的 ctx 写库会失败。
type disconnecting struct {
	*MemoryRecords
	cancel context.CancelFunc
}

func (d *disconnecting) FindCode(ctx context.Context, hash string) (*AuthCode, error) {
	ac, err := d.MemoryRecords.FindCode(ctx, hash)
	d.disconnect()
	return ac, err
}

func (d *disconnecting) FindRefresh(ctx context.Context, hash string) (*RefreshToken, error) {
	rt, err := d.MemoryRecords.FindRefresh(ctx, hash)
	d.disconnect()
	return rt, err
}

func (d *disconnecting) disconnect() {
	if d.cancel != nil {
		d.cancel()
	}
}

func (d *disconnecting) RevokeFamily(ctx context.Context, family string) (int64, error) {
	if err := mustOutliveRequest(ctx); err != nil {
		return 0, err
	}
	return d.MemoryRecords.RevokeFamily(ctx, family)
}

func (d *disconnecting) ExpireFamily(ctx context.Context, family string, at time.Time) (int64, error) {
	if err := mustOutliveRequest(ctx); err != nil {
		return 0, err
	}
	return d.MemoryRecords.ExpireFamily(ctx, family, at)
}

func (d *disconnecting) ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error) {
	if err := mustOutliveRequest(ctx); err != nil {
		return 0, err
	}
	return d.MemoryRecords.ExpireGrant(ctx, userID, clientID, resource, now)
}

// mustOutliveRequest 作废用的 ctx: 没跟着请求取消, 又有时限。
func mustOutliveRequest(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("作废没有时限")
	}
	return nil
}

// tokenDisconnected 发一次 /token, 判定时请求就断开。
func (f *flowFixture) tokenDisconnected(store *disconnecting, form url.Values, c *flowClient) *httptest.ResponseRecorder {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.cancel = cancel
	defer func() { store.cancel = nil }()
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(c.id, c.secret)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// 重放的那个请求断开了, 作废照样做完; 留痕与通知都有固定的名字, 带客户端、资源、条数, 不带是哪个用户。
func TestReplay_断开也作废整组并留痕(t *testing.T) {
	for name, c := range map[string]struct {
		kind   audit.Kind
		replay func(code string, first TokenSet) url.Values
	}{
		"授权码": {audit.TokenCodeReplayDetected, func(code string, _ TokenSet) url.Values {
			return exchangeForm(code, verifierA, appA.redirect())
		}},
		"refresh": {audit.TokenRefreshReplayDetected, func(_ string, first TokenSet) url.Values { return refreshForm(first.RefreshToken) }},
	} {
		t.Run(name, func(t *testing.T) {
			store := &disconnecting{MemoryRecords: NewMemoryRecords()}
			f := newFlowFixtureWith(t, store)
			var logs bytes.Buffer
			var events []audit.Event
			f.handler.svc.grants = NewGrants(store, WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))),
				WithEvents(func(ctx context.Context, e audit.Event) {
					if ctx.Err() != nil {
						t.Errorf("通知带着已取消的 ctx: %v", ctx.Err())
					}
					events = append(events, e)
				}))
			code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
			first := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
			second := mustTokenSet(t, f.token(refreshForm(first.RefreshToken), &appA))
			if len(events) != 0 || logs.Len() != 0 {
				t.Fatalf("正常的兑换与续期就有通知: %+v %s", events, logs.String())
			}

			// 别的客户端拿来也一样: 用过的凭证出现在别处就是泄漏
			mustInvalidGrant(t, f.tokenDisconnected(store, c.replay(code, first), &appB), "重放")
			if n := activeRefreshes(store.MemoryRecords); n != 0 {
				t.Errorf("组里还剩 %d 张可用的", n)
			}
			mustInvalidGrant(t, f.token(refreshForm(second.RefreshToken), &appA), "同一组里的下一张")

			if len(events) == 0 || events[0].Kind != c.kind || events[0].ClientID != appA.id || events[0].Count != 1 || events[0].UserID != "" {
				t.Errorf("通知 = %+v", events)
			}
			var line map[string]any
			if err := json.Unmarshal(bytes.SplitN(logs.Bytes(), []byte("\n"), 2)[0], &line); err != nil {
				t.Fatal(err)
			}
			if line["event"] != string(c.kind) || line["client_id"] != appA.id || line["revoked_count"] != float64(1) || line["level"] != "WARN" {
				t.Errorf("日志 = %v", line)
			}
			for _, secret := range []string{string(f.user.ID), f.user.InternalID, code, first.RefreshToken, HashOpaque(code)} {
				if strings.Contains(strings.ReplaceAll(logs.String(), `"revoked_count":1`, ""), `"`+secret+`"`) {
					t.Errorf("日志里有不该有的 %q", secret)
				}
			}
		})
	}
}

func TestRefreshReuse_宽限内交回时留一条痕(t *testing.T) {
	f := newFlowFixture(t)
	var logs bytes.Buffer
	reuse, err := NewRefreshReuse(10*time.Second, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.handler.svc.grants = NewGrants(f.handler.svc.records, WithRefreshReuse(reuse), WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))))
	token := f.loginAndExchange(t, appA, f.user.ID).RefreshToken
	mustTokenSet(t, f.token(refreshForm(token), &appA))
	if logs.Len() != 0 {
		t.Fatalf("第一次续期就写了: %s", logs.String())
	}
	mustTokenSet(t, f.token(refreshForm(token), &appA))
	if got := logs.String(); strings.Count(got, `"event":"token.refresh_reuse_grace"`) != 1 || !strings.Contains(got, `"client_id":"`+appA.id+`"`) || strings.Contains(got, token) {
		t.Errorf("日志 = %s", got)
	}
}

// consentStoreFixture 接上真的同意记录 (内存), 第三方客户端经 grant 同意过再签码。
func consentStoreFixture(t *testing.T, records *disconnecting) (*consentFixture, *consent.Gate, func(scope string) resourceCode) {
	t.Helper()
	store := consent.NewMemoryStore()
	gate, err := consent.NewGate(store, flowSalt, true)
	if err != nil {
		t.Fatal(err)
	}
	f := newConsentFixture(t, gate)
	f.handler.svc.records, f.handler.svc.grants = records, NewGrants(records)
	return f, gate, func(scope string) resourceCode {
		t.Helper()
		q := resourceQuery(thirdParty, thirdParty.redirect(), verifierA, resAPI, scope)
		if err := store.Insert(t.Context(), &consent.Record{UserID: f.user.ID, ClientID: thirdParty.id, Resource: resAPI, Scope: scope, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		f.approve(w, "/authorize?"+q.Encode(), f.user.ID)
		return resourceCode{form: resourceExchangeForm(thirdParty, locationOf(t, w).Query().Get("code"), verifierA, thirdParty.redirect(), resAPI), store: store}
	}
}

type resourceCode struct {
	form  url.Values
	store *consent.MemoryStore
}

// 签码之后、兑换之前撤销了同意 (撤销没来得及作废这张码): 不签, 这张码也作废; 不算重放。
func TestExchange_同意已撤销时拒绝并作废这张码(t *testing.T) {
	records := &disconnecting{MemoryRecords: NewMemoryRecords()}
	f, _, issue := consentStoreFixture(t, records)
	// 对照: 同意还在
	mustResourceTokens(t, f.token(issue("api.read").form, &thirdParty))

	c := issue("api.read")
	if _, err := c.store.RevokeActive(t.Context(), f.user.ID, thirdParty.id, resAPI, time.Now()); err != nil {
		t.Fatal(err)
	}
	mustInvalidGrant(t, f.tokenDisconnected(records, c.form, &thirdParty), "同意已撤销")
	if n := activeRefreshes(records.MemoryRecords); n != 0 {
		t.Errorf("还有 %d 张可用的 refresh", n)
	}
	// 又同意了一次: 那张码已经作废, 换不出来
	mustResourceTokens(t, f.token(issue("api.read").form, &thirdParty))
	mustInvalidGrant(t, f.token(c.form, &thirdParty), "作废了的授权码")

	t.Run("免同意的登录不查", func(t *testing.T) {
		gate := &fakeGate{}
		f := newConsentFixture(t, gate)
		f.loginAndExchange(t, appA, f.user.ID)
		if gate.checked != 0 {
			t.Errorf("查了 %d 次同意", gate.checked)
		}
	})
	t.Run("查同意出错: 500, 码没动", func(t *testing.T) {
		gate := &fakeGate{granted: true}
		f := newConsentFixture(t, gate)
		q := authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)
		form := exchangeForm(f.login(t, q, f.user.ID), verifierA, thirdParty.redirect())
		gate.err = errInjected
		mustTokenError(t, f.token(form, &thirdParty), http.StatusInternalServerError, "server_error", "查同意出错")
		gate.err = nil
		mustTokenSet(t, f.token(form, &thirdParty))
	})
}

// 同意的范围盖不住令牌的范围时, 续期拒绝 (撤销过、又只同意了一部分)。
func TestRefresh_同意的范围盖不住时拒绝(t *testing.T) {
	records := &disconnecting{MemoryRecords: NewMemoryRecords()}
	f, _, issue := consentStoreFixture(t, records)
	c := issue("api.read api.write")
	ts := mustResourceTokens(t, f.token(c.form, &thirdParty))
	ts = mustResourceTokens(t, f.token(resourceRefreshForm(thirdParty, ts.RefreshToken, resAPI), &thirdParty)) // 对照

	if _, err := c.store.RevokeActive(t.Context(), f.user.ID, thirdParty.id, resAPI, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.store.Insert(t.Context(), &consent.Record{UserID: f.user.ID, ClientID: thirdParty.id, Resource: resAPI, Scope: "api.read", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mustInvalidGrant(t, f.tokenDisconnected(records, resourceRefreshForm(thirdParty, ts.RefreshToken, resAPI), &thirdParty), "只同意了一部分")
	if n := activeRefreshes(records.MemoryRecords); n != 0 {
		t.Errorf("还有 %d 张可用的 refresh", n)
	}
}

// 要同意的客户端, 没装配同意页: 兑换与续期都失败, 不能当成「不用问」放过去。
func TestToken_没装配同意页时要同意的一律不签(t *testing.T) {
	gate := &fakeGate{granted: true}
	f := newConsentFixture(t, gate)
	q := authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)
	refresh := mustTokenSet(t, f.token(exchangeForm(f.login(t, q, f.user.ID), verifierA, thirdParty.redirect()), &thirdParty)).RefreshToken
	code := exchangeForm(f.login(t, q, f.user.ID), verifierA, thirdParty.redirect())

	f.handler.consent = nil
	mustTokenError(t, f.token(refreshForm(refresh), &thirdParty), http.StatusInternalServerError, "server_error", "续期")
	mustTokenError(t, f.token(code, &thirdParty), http.StatusInternalServerError, "server_error", "兑换")
	f.loginAndExchange(t, appA, f.user.ID) // 对照: 免同意的照常
	f.handler.consent = gate
	mustTokenSet(t, f.token(refreshForm(refresh), &thirdParty)) // 令牌没动
}

// auth_time 是登录完成的时刻, 不是在同意页点「允许」的时刻。
func TestApproveAuthorize_auth_time是登录完成的时刻(t *testing.T) {
	f := newConsentFixture(t, &fakeGate{granted: true})
	next := "/authorize?" + authorizeQuery(thirdParty, thirdParty.redirect(), verifierA).Encode()
	authTime := func(signedInAt time.Time) time.Time {
		w := httptest.NewRecorder()
		f.handler.ApproveAuthorize(w, httptest.NewRequest(http.MethodPost, "/consent", nil), next, f.user.ID, signedInAt)
		ts := mustTokenSet(t, f.token(exchangeForm(locationOf(t, w).Query().Get("code"), verifierA, thirdParty.redirect()), &thirdParty))
		return time.Unix(int64(verifiedClaims(t, ts.IDToken)["auth_time"].(float64)), 0)
	}
	signedIn := time.Now().Add(-4 * time.Minute).Truncate(time.Second)
	if got := authTime(signedIn); !got.Equal(signedIn) {
		t.Errorf("auth_time = %v, 期望 %v", got, signedIn)
	}
	if got := authTime(time.Time{}); time.Since(got) > time.Minute {
		t.Errorf("凭证里没记登录时刻时: %v, 期望现在", got)
	}
}

// unavailableVerifier 取不到公钥的验签方 (真的那一个在公钥集刷新失败时也是这样)。
type unavailableVerifier struct{ testVerifier }

func (unavailableVerifier) VerifyToken(context.Context, string, ...jwt.ParserOption) (*jwt.Token, error) {
	return nil, errors.Join(ErrVerificationUnavailable, errInjected)
}

func (unavailableVerifier) VerifyTokenIgnoringExpiry(context.Context, string) (*jwt.Token, error) {
	return nil, errors.Join(ErrVerificationUnavailable, errInjected)
}

// 这边暂时验不了 ≠ 令牌不对: 各端点都不说「令牌无效」。
func TestVerificationUnavailable_不说成令牌不对(t *testing.T) {
	f := newFlowFixtureWith(t, NewMemoryRecords(), func(d *HandlerDeps) { d.Verifier = unavailableVerifier{} })
	ts := f.loginAndExchange(t, appA, f.user.ID)
	w := f.userinfo("Bearer " + ts.AccessToken)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("/userinfo: %d %v", w.Code, w.Header())
	}
	mustTokenError(t, f.revokeToken(url.Values{"token": {ts.AccessToken}}, &appA), http.StatusServiceUnavailable, "server_error", "/revoke")
	q := authorizeQuery(appA, appA.redirect(), verifierA)
	q.Set("id_token_hint", ts.IDToken)
	mustRedirectError(t, f.authorize(q), "/cb", ErrCodeServerError, "state-123")
}
