package op

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// recordTokenLogs 把端点、Service 与授权记录判定的日志都收到一处 (级别从 DEBUG 起)。
func (f *flowFixture) recordTokenLogs() *bytes.Buffer {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.handler.logger, f.handler.svc.logger, f.handler.svc.grants.logger = logger, logger, logger
	return &logs
}

// logLines 一行一条的 JSON 日志, 不带时刻。
func logLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for line := range strings.Lines(logs.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "time")
		lines = append(lines, m)
	}
	return lines
}

// 每次拒绝恰好一行 INFO: 哪个登记过的客户端、对外的错误码、内部原因; 不带凭证, 不带是哪个用户。
func TestToken_每次拒绝记一行原因(t *testing.T) {
	const madeUp = "made-up-by-the-caller"
	with := func(form url.Values, k, v string) url.Values { form.Set(k, v); return form }
	wrongSecret, stranger := appA, flowClient{id: madeUp, secret: "x"}
	wrongSecret.secret = madeUp
	exchange := func(code string) url.Values { return exchangeForm(code, verifierA, appA.redirect()) }

	type fixture struct {
		*resourceFixture
		code, expiredCode, otherCode          string
		refresh, expiredRefresh, endedRefresh string
		resourceRefresh                       string
	}
	for name, c := range map[string]struct {
		send              func(t *testing.T, f *fixture) *httptest.ResponseRecorder
		client            string
		code, why, detail string
	}{
		"表单解不开": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.tokenRaw("client_id="+madeUp+"&grant_type=%zz", "")
		}, "", "invalid_request", "form_malformed", ""},
		"参数重复": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.tokenRaw("grant_type=refresh_token&grant_type=refresh_token", basicFor(appA))
		}, appA.id, "invalid_request", "parameter_repeated", "grant_type"},
		"参数重复, 客户端没登记": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.tokenRaw("scope=a&scope=b&client_id="+madeUp, "")
		}, "", "invalid_request", "parameter_repeated", "scope"},
		"用了两种认证方式": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(refreshForm(f.refresh), "client_secret", appA.secret), &appA)
		}, appA.id, "invalid_request", "client_auth_ambiguous", ""},
		"两处的客户端不同": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(refreshForm(f.refresh), "client_id", madeUp), &appA)
		}, appA.id, "invalid_request", "client_id_mismatch", ""},
		"Basic 的编码不对": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.tokenRaw(refreshForm(f.refresh).Encode(), "Basic "+base64.StdEncoding.EncodeToString([]byte(appA.id+":%zz")))
		}, appA.id, "invalid_client", "client_credentials_malformed", ""},
		"客户端没登记": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(refreshForm(f.refresh), &stranger)
		},
			"", "invalid_client", "client_unknown", ""},
		"secret 不对": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(refreshForm(f.refresh), &wrongSecret)
		},
			appA.id, "invalid_client", "client_secret_mismatch", ""},
		"没有 grant_type": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder { return f.token(url.Values{}, &appA) },
			appA.id, "invalid_request", "parameter_missing", "grant_type"},
		"不支持的 grant_type": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(url.Values{"grant_type": {madeUp}}, &appA)
		}, appA.id, "unsupported_grant_type", "grant_type_unsupported", ""},
		"缺参数": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(exchange(f.code), "code_verifier", ""), &appA)
		}, appA.id, "invalid_request", "parameter_missing", "code_verifier"},
		"verifier 形状不对": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(exchange(f.code), "code_verifier", "short"), &appA)
		}, appA.id, "invalid_request", "code_verifier_malformed", ""},
		"没有这张授权码": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder { return f.token(exchange(madeUp), &appA) },
			appA.id, "invalid_grant", "code_unknown", ""},
		"授权码过期": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(exchange(f.expiredCode), &appA)
		},
			appA.id, "invalid_grant", "code_expired", ""},
		"授权码是别的客户端的": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(exchange(f.otherCode), &appA)
		},
			appA.id, "invalid_grant", "code_of_another_client", ""},
		"回调地址不同": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(exchange(f.code), "redirect_uri", "https://other.example.test/cb"), &appA)
		}, appA.id, "invalid_grant", "redirect_uri_mismatch", ""},
		"PKCE 不对": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(exchange(f.code), "code_verifier", verifierB), &appA)
		}, appA.id, "invalid_grant", "pkce_mismatch", ""},
		"没有这张 refresh": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder { return f.token(refreshForm(madeUp), &appA) },
			appA.id, "invalid_grant", "refresh_unknown", ""},
		"refresh 过期": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(refreshForm(f.expiredRefresh), &appA)
		},
			appA.id, "invalid_grant", "refresh_expired", ""},
		"refresh 是别的客户端的": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(refreshForm(f.refresh), &appB)
		},
			appB.id, "invalid_grant", "refresh_of_another_client", ""},
		"链到了总寿命": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(refreshForm(f.endedRefresh), &appA)
		},
			appA.id, "invalid_grant", "refresh_chain_ended", ""},
		"没授权过的范围": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(with(refreshForm(f.refresh), "scope", madeUp), &appA)
		}, appA.id, "invalid_scope", "scope_not_granted", ""},
		"授权过的范围登记里没有了": {func(t *testing.T, f *fixture) *httptest.ResponseRecorder {
			f.resources.reg = loadTestResources(t, strings.ReplaceAll(testResourcesYAML, "- name: api.", "- name: v2."), flowClientRegistry(t))
			return f.token(resourceRefreshForm(mcpClient, f.resourceRefresh, resAPI), nil)
		}, mcpClient.id, "invalid_grant", "scope_not_registered", ""},
		"要的范围登记里没有了": {func(t *testing.T, f *fixture) *httptest.ResponseRecorder {
			f.resources.reg = loadTestResources(t, strings.Replace(testResourcesYAML, "      - name: api.write\n", "", 1), flowClientRegistry(t))
			return f.token(with(resourceRefreshForm(mcpClient, f.resourceRefresh, resAPI), "scope", "api.write"), nil)
		}, mcpClient.id, "invalid_scope", "scope_not_registered", ""},
		"用户停用了": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			f.users.byID[f.user.ID].Enabled = false
			return f.token(refreshForm(f.refresh), &appA)
		}, appA.id, "invalid_grant", "user_unavailable", ""},
		"资源没登记": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(resourceRefreshForm(mcpClient, f.resourceRefresh, "https://"+madeUp+".example.test"), nil)
		}, mcpClient.id, "invalid_target", "resource_not_registered", ""},
		"资源给了两个": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			form := resourceRefreshForm(mcpClient, f.resourceRefresh, resAPI)
			form.Add("resource", resBare)
			return f.token(form, nil)
		}, mcpClient.id, "invalid_target", "resource_repeated", ""},
		"资源与授权时不同": {func(_ *testing.T, f *fixture) *httptest.ResponseRecorder {
			return f.token(resourceRefreshForm(mcpClient, f.resourceRefresh, resBare), nil)
		}, mcpClient.id, "invalid_target", "resource_mismatch", ""},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newResourceFixture(t)
			f := &fixture{resourceFixture: rf}
			f.refresh = f.loginAndExchange(t, appA, f.user.ID).RefreshToken
			f.code = f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
			f.otherCode = f.login(t, authorizeQuery(appB, appB.redirect(), verifierA), f.user.ID)
			f.expiredCode, f.expiredRefresh, f.endedRefresh = "expired-code", "expired-refresh", "ended-refresh"
			past, long, soon := time.Now().Add(-time.Minute), time.Now().Add(-2*flowRefreshMaxLifetime), time.Now().Add(time.Hour)
			if err := f.store.InsertCode(t.Context(), &AuthCode{CodeHash: HashOpaque(f.expiredCode), ClientID: appA.id, UserID: f.user.ID, ExpiresAt: past}); err != nil {
				t.Fatal(err)
			}
			for token, rec := range map[string]RefreshToken{
				f.expiredRefresh: {FamilyStartedAt: &past, ExpiresAt: past}, f.endedRefresh: {FamilyStartedAt: &long, ExpiresAt: soon},
			} {
				rec.TokenHash, rec.FamilyID, rec.ClientID, rec.UserID, rec.Scope = HashOpaque(token), token, appA.id, f.user.ID, flowScope
				f.addRefresh(t, &rec)
			}
			code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
			f.resourceRefresh = mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil)).RefreshToken

			logs := f.recordTokenLogs()
			w := c.send(t, f)
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error != c.code || w.Code < 400 || w.Code >= 500 {
				t.Fatalf("回了 %d %s, 期望 %s", w.Code, w.Body, c.code)
			}
			lines := logLines(t, logs)
			if len(lines) != 1 {
				t.Fatalf("记了 %d 行, 期望 1: %s", len(lines), logs)
			}
			want := map[string]any{"level": "INFO", "event": "token.rejected", "client_id": c.client, "error": c.code, "reason": c.why}
			if c.detail != "" {
				want["parameter"] = c.detail
			}
			got := lines[0]
			delete(got, "msg")
			if len(got) != len(want) {
				t.Errorf("字段 = %v, 期望 %v", got, want)
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s = %v, 期望 %v", k, got[k], v)
				}
			}
			for what, secret := range map[string]string{"对方随便填的内容": madeUp, "授权码": f.code, "别的客户端的授权码": f.otherCode, "refresh": f.refresh,
				"给资源的 refresh": f.resourceRefresh, "secret": appA.secret, "verifier": verifierA, "内部编号": f.user.InternalID, "邮箱": f.user.Email} {
				if strings.Contains(logs.String(), secret) {
					t.Errorf("日志里有%s: %s", what, logs)
				}
			}
		})
	}
}

// addRefresh 直接放进一张 refresh (经一张授权码登记)。
func (f *resourceFixture) addRefresh(t *testing.T, rt *RefreshToken) {
	t.Helper()
	code := &AuthCode{CodeHash: "code-of-" + rt.TokenHash, ClientID: rt.ClientID, UserID: rt.UserID, ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.store.InsertCode(t.Context(), code); err != nil {
		t.Fatal(err)
	}
	if won, err := f.store.ExchangeCode(t.Context(), code.CodeHash, time.Now(), rt); err != nil || !won {
		t.Fatalf("登记 refresh: %v %v", won, err)
	}
}

// 判定的地方已经留过痕的 (重放、同意已撤销), 端点不再记第二行; 限流由限流那一层记。
func TestToken_已经留过痕的拒绝不重复记(t *testing.T) {
	t.Run("重放", func(t *testing.T) {
		f := newFlowFixture(t)
		code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
		first := mustTokenSet(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA))
		mustTokenSet(t, f.token(refreshForm(first.RefreshToken), &appA))
		for event, form := range map[string]url.Values{
			"token.refresh_replay_detected": refreshForm(first.RefreshToken), "token.code_replay_detected": exchangeForm(code, verifierA, appA.redirect()),
		} {
			logs := f.recordTokenLogs()
			mustInvalidGrant(t, f.token(form, &appA), event)
			if lines := logLines(t, logs); len(lines) != 1 || lines[0]["event"] != event {
				t.Errorf("%s: 日志 = %s", event, logs)
			}
		}
	})
	t.Run("同意已撤销", func(t *testing.T) {
		f := newResourceFixture(t)
		login := func(verifier string) url.Values {
			code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifier, resAPI, ""), f.user.ID)
			return resourceExchangeForm(mcpClient, code, verifier, mcpClient.redirect(), resAPI)
		}
		first := mustResourceTokens(t, f.token(login(verifierA), nil))
		pending := login(verifierB)
		f.handler.consent = consentGone{}
		for what, form := range map[string]url.Values{"续期": resourceRefreshForm(mcpClient, first.RefreshToken, resAPI), "兑换": pending} {
			logs := f.recordTokenLogs()
			mustInvalidGrant(t, f.token(form, nil), what)
			if lines := logLines(t, logs); len(lines) != 1 || lines[0]["reason"] != "consent_withdrawn" || lines[0]["event"] != "token.rejected" {
				t.Errorf("%s: 日志 = %s", what, logs)
			}
		}
	})
	t.Run("超出限流", func(t *testing.T) {
		f, lim := newLimitedFixture(t, 1)
		logs := f.recordTokenLogs()
		f.handler.clientLimiter = ratelimit.WithRejectionLog(lim, "client", f.handler.logger)
		lim.Take(t.Context(), appA.id)
		mustRateLimited(t, f.token(refreshForm("x"), &appA), "超出限流")
		if lines := logLines(t, logs); len(lines) != 1 || lines[0]["event"] != ratelimit.EventRejected {
			t.Errorf("日志 = %s", logs)
		}
	})
	t.Run("换成了", func(t *testing.T) {
		f := newFlowFixture(t)
		first := f.loginAndExchange(t, appA, f.user.ID)
		logs := f.recordTokenLogs()
		mustTokenSet(t, f.token(refreshForm(first.RefreshToken), &appA))
		if strings.Contains(logs.String(), eventTokenRejected) {
			t.Errorf("日志 = %s", logs)
		}
	})
}

// 授权码与 refresh 为什么用不了, 只有日志分得开: 对外是同一句 (不说这一张存在、是别人的、用过了)。
func TestGrantErrors_同一种凭证对外是同一句(t *testing.T) {
	for _, family := range [][]error{
		{ErrCodeInvalid, ErrCodeReplayed, errCodeUnknown, errCodeExpired, errCodeOfAnotherClient, errCodeConsentWithdrawn},
		{ErrRefreshInvalid, ErrRefreshReplayed, errRefreshUnknown, errRefreshExpired, errRefreshOfAnotherClient, ErrConsentWithdrawn},
	} {
		want, _ := grantErrorResponse(family[0])
		for _, err := range family {
			if got, ok := grantErrorResponse(err); !ok || got.code != want.code || got.desc != want.desc {
				t.Errorf("%v: 对外是 (%s, %q), 期望 (%s, %q)", err, got.code, got.desc, want.code, want.desc)
			}
		}
	}
}

// consentGone 同意已被撤销。
type consentGone struct{ consentedBefore }

func (consentGone) Granted(context.Context, account.UserID, string, string, string) (bool, error) {
	return false, nil
}

// 撤销接口与 /token 共用客户端认证, 它被拒不记成换令牌被拒。
func TestRevoke_认证失败不记成换令牌被拒(t *testing.T) {
	f := newFlowFixture(t)
	logs := f.recordTokenLogs()
	r := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader("token=x&client_id=nobody"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	mustTokenError(t, w, http.StatusUnauthorized, "invalid_client", "没登记的客户端")
	if strings.Contains(logs.String(), eventTokenRejected) {
		t.Errorf("日志 = %s", logs)
	}
}

// oneClientByURL 只认一个按网址认的客户端。
type oneClientByURL string

func (c oneClientByURL) FindByClientID(_ context.Context, id string) (*client.Client, error) {
	if id != string(c) {
		return nil, client.ErrClientNotFound
	}
	return &client.Client{ClientID: id, ClientType: client.TypePublic, FromMetadataDocument: true}, nil
}

// 按网址认的客户端: 落在部署者列出的可信前缀下才认得, 日志照记它的网址。
func TestToken_按网址认的客户端被拒时记它的网址(t *testing.T) {
	const byURL = "https://client.example.test/oauth/metadata"
	f := newFlowFixture(t)
	f.handler.backChannel = oneClientByURL(byURL)
	logs := f.recordTokenLogs()
	form := refreshForm("never-issued")
	form.Set("client_id", byURL)
	mustInvalidGrant(t, f.token(form, nil), "没有这张")
	if lines := logLines(t, logs); len(lines) != 1 || lines[0]["client_id"] != byURL || lines[0]["reason"] != "refresh_unknown" {
		t.Errorf("日志 = %s", logs)
	}
}
