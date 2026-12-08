package op

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/ratelimit"
	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// /token 与 /revoke 按 client_id 限流: 排在核对 secret 之前, 每个请求都计数。

// newLimitedFixture 装上按 client_id 限流 (每个 client 最多连续 burst 个请求) 的流程装置。
func newLimitedFixture(t *testing.T, burst int) (*flowFixture, *ratelimit.Memory) {
	t.Helper()
	// 每秒补 0.001 个: 测试期间等于不补
	lim, err := ratelimit.NewMemory(ratelimit.Rule{Rate: 0.001, Burst: burst}, 100)
	if err != nil {
		t.Fatal(err)
	}
	f := newFlowFixtureWith(t, newMemGrantStore(), func(d *HandlerDeps) { d.ClientLimiter = lim })
	return f, lim
}

// mustRateLimited 断言 429: 响应体与 /token 其余错误同形且不缓存, 带 Retry-After。
func mustRateLimited(t *testing.T, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	mustTokenError(t, w, http.StatusTooManyRequests, ErrCodeTemporarilyUnavailable, why)
	secs, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || secs < 1 {
		t.Errorf("%s: Retry-After = %q, 应为正整数秒", why, w.Header().Get("Retry-After"))
	}
}

// TestToken_按client限流 失败用完配额后, 连带着正确 secret 的请求也先回 429 (说明限流在核对
// secret 之前); 别的 client 不受影响。
func TestToken_按client限流(t *testing.T) {
	f, _ := newLimitedFixture(t, 2)
	wrong := appA
	wrong.secret = "not-the-secret"

	for i := range 2 {
		code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
		w := f.token(exchangeForm(code, verifierA, appA.redirect()), &wrong)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误 secret: %d, 应为 401 (还在配额内)", i+1, w.Code)
		}
	}
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	mustRateLimited(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &wrong), "配额用完后错误 secret")
	// 正确的 secret 也是 429: 超限时不再核对 secret (核对可能是 bcrypt)
	mustRateLimited(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), "配额用完后正确 secret")

	// 对照: 别的 client 各算各的, 照常换到令牌
	f.loginAndExchange(t, appB, f.user.ID)
}

// TestToken_按client限流_阈值以内照常 阈值以内带着正确 secret 的请求全部照常换到令牌;
// 正确的请求同样计数, 超过阈值即 429。
func TestToken_按client限流_阈值以内照常(t *testing.T) {
	const burst = 6
	f, _ := newLimitedFixture(t, burst)
	for range burst / 2 {
		ts := f.loginAndExchange(t, appA, f.user.ID)                  // 一个请求
		mustTokenSet(t, f.token(refreshForm(ts.RefreshToken), &appA)) // 又一个
	}
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	mustRateLimited(t, f.token(exchangeForm(code, verifierA, appA.redirect()), &appA), "第 burst+1 个请求")
}

// TestToken_没登记的client不进限流表 随便编的 client_id 回 invalid_client, 不撑大限流表。
func TestToken_没登记的client不进限流表(t *testing.T) {
	f, lim := newLimitedFixture(t, 1)
	for i := range 20 {
		ghost := flowClient{id: "ghost-" + strconv.Itoa(i), secret: "x"}
		mustTokenError(t, f.token(refreshForm("x"), &ghost), http.StatusUnauthorized, "invalid_client", "没登记的 client")
	}
	if n := lim.Size(); n != 0 {
		t.Errorf("限流表里有 %d 个 key, 没登记的 client_id 不该进表", n)
	}
	// 对照: 登记过的 client 认证失败才进表
	wrong := appA
	wrong.secret = "not-the-secret"
	f.token(refreshForm("x"), &wrong)
	if n := lim.Size(); n != 1 {
		t.Errorf("登记过的 client 认证失败后限流表应有 1 个 key, 实际 %d", n)
	}
}

// TestRevoke_按client限流 撤销接口与 /token 用同一套客户端认证, 同样限流。
func TestRevoke_按client限流(t *testing.T) {
	f, _ := newLimitedFixture(t, 1)
	wrong := appA
	wrong.secret = "not-the-secret"
	form := url.Values{"token": {"whatever"}}
	if w := f.revokeToken(form, &wrong); w.Code != http.StatusUnauthorized {
		t.Fatalf("第一次错误 secret: %d, 应为 401", w.Code)
	}
	mustRateLimited(t, f.revokeToken(form, &appA), "撤销: 配额用完后")
	// 对照: 别的 client 照常 (查不到的令牌按 RFC 7009 回 200)
	if w := f.revokeToken(form, &appB); w.Code != http.StatusOK {
		t.Errorf("别的 client 撤销: %d, 应为 200", w.Code)
	}
}

// TestToken_按来源地址限流 真实的 op handler 包在全局中间件 (server.Wrap) 里, /token 按来源
// 地址限流: 阈值以内照常换到令牌 (200), 超出回 429 (与协议其余错误同形); 别的来源不受影响。
func TestToken_按来源地址限流(t *testing.T) {
	const burst = 3
	f := newFlowFixture(t)
	lim, err := ratelimit.NewMemory(ratelimit.Rule{Rate: 0.001, Burst: burst}, 100)
	if err != nil {
		t.Fatal(err)
	}
	h := server.Wrap(f.mux, server.Options{Routes: server.Routes{tokenPath: {Class: server.ClassToken}}, Limits: server.SourceLimits{
		Token: server.SourceLimit{Limiter: lim, Reject: WriteRateLimited},
	}})
	exchangeFrom := func(source string) *httptest.ResponseRecorder {
		code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(exchangeForm(code, verifierA, appA.redirect()).Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(appA.id, appA.secret)
		r.RemoteAddr = source
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for range burst {
		mustTokenSet(t, exchangeFrom("198.51.100.1:4000"))
	}
	w := exchangeFrom("198.51.100.1:4000")
	mustRateLimited(t, w, "同一来源超出阈值")
	if w.Header().Get(server.RequestIDHeader) == "" {
		t.Error("429 应带请求编号")
	}
	// 对照: 别的来源照常
	mustTokenSet(t, exchangeFrom("198.51.100.2:4000"))
}

// TestReplay_安全事件带请求上下文 重放这类安全事件 (记在存储层) 用的是请求的 ctx:
// 经全局中间件后带上这次请求的编号与来源地址。用真实的 Repository (dev 库, 行带测试标记)。
func TestReplay_安全事件带请求上下文(t *testing.T) {
	e := repositoryEnv(storagetest.Open(t))(t)
	token := e.insertRefresh(t, "replay-ctx", "family-replay-ctx", time.Now().Add(time.Hour))
	e.mustConsumeRefresh(t, token, "第一次")

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(&buf, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var replayErr error
	h := server.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, replayErr = e.store.ConsumeRefresh(r.Context(), token, acceptRefresh)
	}), server.Options{})
	r := httptest.NewRequest(http.MethodPost, "/token", nil)
	r.RemoteAddr = "198.51.100.66:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !errors.Is(replayErr, ErrRefreshReplayed) {
		t.Fatalf("第二次应判为重放: %v", replayErr)
	}

	var event map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && strings.Contains(fmt.Sprint(m["msg"]), "重放") {
			event = m
		}
	}
	if event == nil {
		t.Fatalf("没有重放的安全事件日志: %s", buf.String())
	}
	if event["request_id"] != w.Header().Get(server.RequestIDHeader) || event["client_ip"] != "198.51.100.66" {
		t.Errorf("重放事件应带这次请求的编号与来源: %v", event)
	}
	if strings.Contains(buf.String(), token) {
		t.Error("日志里出现了 refresh 令牌")
	}
}
