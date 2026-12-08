package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/ratelimit"
)

// captureLogs 把 slog 的默认 logger 换成写进缓冲区的 JSON (经 NewContextLogHandler),
// 测试结束时换回。返回取出已记日志的函数。
func captureLogs(t *testing.T) func() []map[string]any {
	t.Helper()
	var (
		mu  sync.Mutex
		buf bytes.Buffer
	)
	prev := slog.Default()
	slog.SetDefault(slog.New(NewContextLogHandler(slog.NewJSONHandler(&lockedWriter{mu: &mu, w: &buf}, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatalf("日志不是 JSON: %q", line)
			}
			out = append(out, m)
		}
		return out
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// eventsNamed 取出 event 字段等于 name 的日志。
func eventsNamed(logs []map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, l := range logs {
		if l["event"] == name {
			out = append(out, l)
		}
	}
	return out
}

// testMux 测试用的路由: 几个与生产同名的路径, 外加会 panic 的。
func testMux() *http.ServeMux {
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request) {
		slog.InfoContext(r.Context(), "业务日志")
		_, _ = w.Write([]byte("ok"))
	}
	mux.HandleFunc("POST /token", ok)
	mux.HandleFunc("GET /authorize", ok)
	mux.HandleFunc("GET /userinfo", ok)
	mux.HandleFunc("GET /jwks", ok)
	mux.HandleFunc("GET /federation/{provider}/callback", ok)
	mux.HandleFunc("GET /panic", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "half=done")
		w.Header().Set("Location", "/somewhere")
		panic("坏了")
	})
	mux.HandleFunc("GET /panic-late", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("half"))
		panic("写了一半")
	})
	mux.HandleFunc("GET /abort", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	NewHealth(Check{Name: "always-down", Probe: func(context.Context) error { return io.EOF }}).Register(mux)
	return mux
}

func serveOne(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestRequestID 每个请求一个编号, 写进响应头与这次请求的每条日志; 不采信请求方带来的编号。
func TestRequestID(t *testing.T) {
	logs := captureLogs(t)
	h := Wrap(testMux(), Options{Routes: testRoutes})

	r := httptest.NewRequest("GET", "/authorize", nil)
	r.Header.Set(RequestIDHeader, "forged-id")
	w1 := serveOne(h, r)
	w2 := serveOne(h, httptest.NewRequest("GET", "/authorize", nil))
	id1, id2 := w1.Header().Get(RequestIDHeader), w2.Header().Get(RequestIDHeader)
	if id1 == "" || id2 == "" || id1 == id2 {
		t.Fatalf("请求编号应各不相同且非空: %q %q", id1, id2)
	}
	if id1 == "forged-id" {
		t.Error("采信了请求方带来的编号")
	}
	var biz, access int
	for _, l := range logs() {
		if l["request_id"] == "forged-id" {
			t.Errorf("日志里出现了请求方带来的编号: %v", l)
		}
		switch l["msg"] {
		case "业务日志":
			biz++
			if l["request_id"] != id1 && l["request_id"] != id2 {
				t.Errorf("业务日志的 request_id = %v, 应为本次请求的编号", l["request_id"])
			}
			if l["client_ip"] != "192.0.2.1" { // httptest 的默认对端
				t.Errorf("业务日志的 client_ip = %v", l["client_ip"])
			}
		case "HTTP 请求":
			access++
		}
	}
	if biz != 2 || access != 2 {
		t.Errorf("业务日志 %d 条、访问日志 %d 条, 应各 2 条", biz, access)
	}
	// 不在请求里的日志不带这两个字段
	slog.Info("后台日志")
	for _, l := range logs() {
		if l["msg"] == "后台日志" {
			if _, ok := l["request_id"]; ok {
				t.Errorf("后台日志不该有 request_id: %v", l)
			}
		}
	}
}

// TestAccessLog 访问日志的字段; ⛔ 不带查询串、Authorization、Cookie、表单内容。
func TestAccessLog(t *testing.T) {
	logs := captureLogs(t)
	h := Wrap(testMux(), Options{Routes: testRoutes})
	const (
		code   = "authcode-SECRET-1"
		state  = "state-SECRET-2"
		bearer = "bearer-SECRET-3"
		cookie = "cookie-SECRET-4"
		form   = "client_secret=form-SECRET-5"
	)
	serveOne(h, httptest.NewRequest("GET", "/federation/google/callback?code="+code+"&state="+state, nil))
	r := httptest.NewRequest("GET", "/authorize?code_challenge="+code, nil)
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set("Cookie", "akasha_fed="+cookie)
	serveOne(h, r)
	tr := httptest.NewRequest("POST", "/token", strings.NewReader(form))
	tr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	serveOne(h, tr)
	serveOne(h, httptest.NewRequest("GET", "/no/such/path", nil))

	all := logs()
	raw, _ := json.Marshal(all)
	for _, secret := range []string{"SECRET", "code=", "state="} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("日志里出现了 %q: %s", secret, raw)
		}
	}
	access := eventsNamed(all, EventAccess)
	if len(access) != 4 {
		t.Fatalf("访问日志 %d 条, 应为 4 条", len(access))
	}
	cb := access[0]
	want := map[string]any{"method": "GET", "route": "GET /federation/{provider}/callback",
		"path": "/federation/google/callback", "status": float64(200), "bytes": float64(2), "level": "INFO"}
	for k, v := range want {
		if cb[k] != v {
			t.Errorf("访问日志 %s = %v, 应为 %v", k, cb[k], v)
		}
	}
	for _, k := range []string{"duration_ms", "request_id", "client_ip"} {
		if _, ok := cb[k]; !ok {
			t.Errorf("访问日志缺 %s: %v", k, cb)
		}
	}
	if nf := access[3]; nf["status"] != float64(404) || nf["route"] != "" || nf["path"] != "/no/such/path" {
		t.Errorf("没匹配上的路径: %v", nf)
	}
}

// TestAccessLog_探针 探针成功不记, 失败记。
func TestAccessLog_探针(t *testing.T) {
	logs := captureLogs(t)
	h := Wrap(testMux(), Options{Routes: testRoutes})
	for range 3 {
		serveOne(h, httptest.NewRequest("GET", "/healthz", nil))
	}
	if w := serveOne(h, httptest.NewRequest("GET", "/readyz", nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz 应为 503: %d", w.Code)
	}
	access := eventsNamed(logs(), EventAccess)
	if len(access) != 1 || access[0]["path"] != "/readyz" || access[0]["status"] != float64(503) {
		t.Errorf("应只有一条 /readyz 503 的访问日志: %v", access)
	}
}

// TestRecover handler panic: 记带堆栈与请求编号的日志, 回 500; 只属于正常响应的头去掉,
// 外层设的头 (请求编号、安全头) 保留。
func TestRecover(t *testing.T) {
	logs := captureLogs(t)
	h := Wrap(testMux(), Options{Routes: testRoutes})
	w := serveOne(h, httptest.NewRequest("GET", "/panic", nil))
	if w.Code != http.StatusInternalServerError || w.Body.String() != "internal server error" {
		t.Fatalf("应回 500: %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
		t.Errorf("崩溃前设的头应当去掉: %v", w.Header())
	}
	id := w.Header().Get(RequestIDHeader)
	if id == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("请求编号与安全头应当保留: %v", w.Header())
	}
	all := logs()
	panics := eventsNamed(all, EventPanic)
	if len(panics) != 1 {
		t.Fatalf("应有一条 %s: %v", EventPanic, all)
	}
	p := panics[0]
	if p["request_id"] != id || p["panic"] != "坏了" || p["level"] != "ERROR" ||
		!strings.Contains(p["stack"].(string), "goroutine") || p["response_started"] != false {
		t.Errorf("panic 日志不对: %v", p)
	}
	access := eventsNamed(all, EventAccess)
	if len(access) != 1 || access[0]["status"] != float64(500) || access[0]["route"] != "GET /panic" {
		t.Errorf("访问日志应记到 500 与路由: %v", access)
	}
}

// TestRecover_响应已开始 状态码改不了: 中止连接 (ErrAbortHandler), 不把半截响应当成完整的。
func TestRecover_响应已开始(t *testing.T) {
	logs := captureLogs(t)
	srv := httptest.NewServer(Wrap(testMux(), Options{Routes: testRoutes}))
	defer srv.Close()
	srv.Config.ErrorLog = NewErrorLog(slog.Default().Handler())

	resp, err := http.Get(srv.URL + "/panic-late")
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Error("响应开始后崩溃, 客户端应当读到连接中断, 而不是一个完整的响应")
	}
	// 对照: 正常的请求读得完
	resp, err = http.Get(srv.URL + "/authorize")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "ok" {
		t.Errorf("正常请求: %q %v", body, err)
	}
	// 服务端等连接处理完才把日志写全; 稍等一下
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(eventsNamed(logs(), EventAccess)) < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	panics := eventsNamed(logs(), EventPanic)
	if len(panics) != 1 || panics[0]["response_started"] != true {
		t.Errorf("应有一条 response_started=true 的 panic 日志: %v", panics)
	}
}

// TestRecover_有意的中止原样外抛 http.ErrAbortHandler 不是崩溃, 不记、不回 500。
func TestRecover_有意的中止原样外抛(t *testing.T) {
	logs := captureLogs(t)
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Errorf("应原样外抛 ErrAbortHandler, 实际 %v", p)
		}
		if n := len(eventsNamed(logs(), EventPanic)); n != 0 {
			t.Errorf("有意的中止不该记成崩溃: %d 条", n)
		}
	}()
	serveOne(Recover(testMux()), httptest.NewRequest("GET", "/abort", nil))
}

// fixedLimiter 测试用: 每个 key 放行前 n 个, 之后一律拒绝; 记下见过的 key。
type fixedLimiter struct {
	mu   sync.Mutex
	n    int
	seen map[string]int
}

func newFixedLimiter(n int) *fixedLimiter { return &fixedLimiter{n: n, seen: map[string]int{}} }

func (l *fixedLimiter) Take(_ context.Context, key string) ratelimit.Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen[key]++
	if l.seen[key] > l.n {
		return ratelimit.Decision{RetryAfter: 1500 * time.Millisecond}
	}
	return ratelimit.Decision{Allowed: true}
}

// TestRateLimitBySource 各类各算各的; 超限回 429 + Retry-After; 探针不限; 429 也带安全头、
// CORS 头与请求编号; 来源按可信代理规则取 (伪造的头不采信)。
func TestRateLimitBySource(t *testing.T) {
	token, browser := newFixedLimiter(2), newFixedLimiter(1)
	var rejectedToken bool
	limits := SourceLimits{
		Token: SourceLimit{Limiter: token, Reject: func(w http.ResponseWriter, retry time.Duration) {
			rejectedToken = true
			w.Header().Set("Retry-After", ratelimit.RetryAfterHeader(retry))
			w.WriteHeader(http.StatusTooManyRequests)
		}},
		Browser: SourceLimit{Limiter: browser},
	}
	proxy := mustProxy(t, "X-Forwarded-For", "203.0.113.0/24")
	h := Wrap(testMux(), Options{Routes: testRoutes, Limits: limits, Proxy: proxy})
	post := func(peer, xff string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{"a": {"b"}}.Encode()))
		r.RemoteAddr = peer
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return serveOne(h, r)
	}

	// 两个来源各有 2 个配额
	for i := range 2 {
		if w := post("198.51.100.1:1", ""); w.Code != http.StatusOK {
			t.Fatalf("来源 1 第 %d 个: %d", i+1, w.Code)
		}
	}
	w := post("198.51.100.1:1", "")
	if w.Code != http.StatusTooManyRequests || !rejectedToken || w.Header().Get("Retry-After") != "2" {
		t.Fatalf("来源 1 第 3 个应回 429 + Retry-After 2 (经注入的 Reject): %d %v", w.Code, w.Header())
	}
	if w.Header().Get(RequestIDHeader) == "" || w.Header().Get("X-Frame-Options") != "DENY" ||
		w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("429 也要带请求编号、安全头与 CORS 头: %v", w.Header())
	}
	if w := post("198.51.100.2:1", ""); w.Code != http.StatusOK {
		t.Errorf("来源 2 不受来源 1 影响: %d", w.Code)
	}
	// 伪造转发头的直连请求按对端地址计: 198.51.100.1 已用完
	if w := post("198.51.100.1:1", "198.51.100.77"); w.Code != http.StatusTooManyRequests {
		t.Errorf("对端不可信时伪造的头不该换来新配额: %d", w.Code)
	}
	// 可信代理转来的按头里的地址计
	if w := post("203.0.113.5:1", "198.51.100.77"); w.Code != http.StatusOK {
		t.Errorf("可信代理转来的新来源应放行: %d", w.Code)
	}
	if token.seen["198.51.100.77"] != 1 {
		t.Errorf("可信代理转来的请求应按头里的地址计: %v", token.seen)
	}

	// 浏览器一类各算各的, 默认的 429 是纯文本、带 Retry-After、不缓存
	serveOne(h, httptest.NewRequest("GET", "/authorize", nil))
	bw := serveOne(h, httptest.NewRequest("GET", "/authorize", nil))
	if bw.Code != http.StatusTooManyRequests || bw.Header().Get("Retry-After") != "2" ||
		bw.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(bw.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("浏览器一类第 2 个: %d %v", bw.Code, bw.Header())
	}
	// 没配的类别 (userinfo、public) 不限
	for range 5 {
		if w := serveOne(h, httptest.NewRequest("GET", "/jwks", nil)); w.Code != http.StatusOK {
			t.Fatalf("没配限流的类别不该被限: %d", w.Code)
		}
	}
	// 探针不限, 也不进任何一类的账
	for range 10 {
		if w := serveOne(h, httptest.NewRequest("GET", "/healthz", nil)); w.Code != http.StatusOK {
			t.Fatalf("探针不该被限: %d", w.Code)
		}
	}
	if browser.seen["192.0.2.1"] != 2 {
		t.Errorf("探针不该进浏览器一类的账: %v", browser.seen)
	}
}

// TestRateLimitBySource_路径分类 每个路径落进哪一类: 按 Routes 里的分类, 没列的归浏览器一类,
// 探针不限 (实际的协议端点各归哪一类由装配处生成, 在 cmd/akasha 的测试里锁住)。
func TestRateLimitBySource_路径分类(t *testing.T) {
	var l SourceLimits
	cases := map[string]*SourceLimit{
		"/token": &l.Token, "/revoke": &l.Token,
		"/userinfo": &l.Userinfo,
		"/jwks":     &l.Public, "/.well-known/openid-configuration": &l.Public, "/.well-known/oauth-authorization-server": &l.Public,
		"/authorize": &l.Browser, "/login": &l.Browser, "/federation/google/start": &l.Browser,
		"/consent": &l.Browser, "/account/authorized-apps": &l.Browser, "/end_session": &l.Browser,
		"/": &l.Browser, "/privacy": &l.Browser, "/no/such/path": &l.Browser,
		"/healthz": nil, "/readyz": nil, "/health": &l.Browser,
	}
	for path, want := range cases {
		if got := l.forPath(testRoutes, path); got != want {
			t.Errorf("%s 归类错了", path)
		}
	}
}

func TestNewErrorLog(t *testing.T) {
	var buf bytes.Buffer
	NewErrorLog(slog.NewJSONHandler(&buf, nil)).Printf("http: TLS handshake error from %s", "198.51.100.1:1")
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("应输出 JSON: %q", buf.String())
	}
	if m["level"] != "WARN" || !strings.Contains(m["msg"].(string), "TLS handshake error") {
		t.Errorf("应为 WARN 级别并保留原文: %v", m)
	}
}

// TestWrap_追踪钩子 追踪那一层 (Options.Trace) 在请求信息之内: 拿得到请求编号与来源;
// 它记下的 trace id 由日志 handler 补进访问日志与业务日志; 路由之后经 OnRoute 收到路由模式,
// 没匹配上的不通知。
func TestWrap_追踪钩子(t *testing.T) {
	logs := captureLogs(t)
	var routes []string
	trace := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := RequestInfoFrom(r.Context())
			if info == nil || info.ID == "" {
				t.Fatal("追踪那一层应拿得到请求上下文")
			}
			info.TraceID, info.SpanID = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
			info.OnRoute = func(p string) { routes = append(routes, p) }
			next.ServeHTTP(w, r)
		})
	}
	h := Wrap(testMux(), Options{Routes: testRoutes, Trace: trace})
	serveOne(h, httptest.NewRequest("POST", "/token", nil))
	serveOne(h, httptest.NewRequest("GET", "/no/such/path", nil))
	if len(routes) != 1 || routes[0] != "POST /token" {
		t.Errorf("OnRoute 应只收到一次 POST /token: %v", routes)
	}
	n := 0
	for _, l := range logs() {
		if l["msg"] == "业务日志" || l["event"] == EventAccess {
			n++
			if l["trace_id"] != "0af7651916cd43dd8448eb211c80319c" || l["span_id"] != "b7ad6b7169203331" {
				t.Errorf("日志应带 trace_id 与 span_id: %v", l)
			}
		}
	}
	if n != 3 {
		t.Errorf("应有 1 条业务日志与 2 条访问日志, 实际 %d 条", n)
	}
	// 对照: 没有追踪编号时日志里没有这两个字段
	logs2 := captureLogs(t)
	serveOne(Wrap(testMux(), Options{Routes: testRoutes}), httptest.NewRequest("POST", "/token", nil))
	for _, l := range logs2() {
		if _, ok := l["trace_id"]; ok {
			t.Errorf("没有追踪时不该有 trace_id: %v", l)
		}
	}
}
