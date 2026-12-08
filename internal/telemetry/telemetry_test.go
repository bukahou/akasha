package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/bukahou/akasha/internal/server"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// TestConfigFromEnv 启用规则: 只看标准的 OTEL_* 变量; 没配端点不启用; 不支持的值报错。
func TestConfigFromEnv(t *testing.T) {
	const ep = "http://collector.example.test:4317"
	cases := []struct {
		name    string
		env     map[string]string
		enabled bool
		err     error
	}{
		{"什么都没配", map[string]string{}, false, nil},
		{"通用端点", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep}, true, nil},
		{"追踪专用端点", map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": ep}, true, nil},
		{"端点只有空白", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "  "}, false, nil},
		{"SDK 关掉", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_SDK_DISABLED": "TRUE"}, false, nil},
		{"SDK 不是 true", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_SDK_DISABLED": "false"}, true, nil},
		{"导出器 none", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_TRACES_EXPORTER": "none"}, false, nil},
		{"导出器 otlp", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_TRACES_EXPORTER": "otlp"}, true, nil},
		{"导出器不支持", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_TRACES_EXPORTER": "zipkin"}, false, errUnsupportedExporter},
		{"协议 grpc", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}, true, nil},
		{"协议 http", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf"}, false, errUnsupportedProtocol},
		{"追踪专用协议优先", map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": ep, "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "grpc"}, true, nil},
	}
	for _, c := range cases {
		got, err := ConfigFromEnv(envOf(c.env))
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) {
			t.Errorf("%s: err = %v, 应为 %v", c.name, err, c.err)
			continue
		}
		if got.Enabled() != c.enabled {
			t.Errorf("%s: Enabled = %v, 应为 %v", c.name, got.Enabled(), c.enabled)
		}
	}
}

// TestStart_没启用时什么都不做 不建导出器 (不连任何地址)、不包 otelhttp、关停是空操作。
func TestStart_没启用时什么都不做(t *testing.T) {
	tr, err := Start(context.Background(), Config{})
	if err != nil || tr.Enabled() {
		t.Fatalf("没启用: %v %v", tr.Enabled(), err)
	}
	mux := http.NewServeMux()
	if h := tr.Middleware(mux); h != http.Handler(mux) {
		t.Error("没启用时不该包 otelhttp")
	}
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Errorf("没启用时关停应是空操作: %v", err)
	}
}

// TestStart_启用后关停限时 端点不通 (拒绝连接) 时: 启动不阻塞; 关停在给的时限内返回。
func TestStart_启用后关停限时(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "30000")
	cfg, err := ConfigFromEnv(func(k string) string {
		if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
			return "http://127.0.0.1:1"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	tr, err := Start(context.Background(), cfg)
	if err != nil || !tr.Enabled() {
		t.Fatalf("应启用: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("启动用了 %v: 建导出器不该等连接", d)
	}
	h := tr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/jwks", nil))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start = time.Now()
	_ = tr.Shutdown(ctx) // 送不出去会报错, 这里只看它按时返回
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("关停用了 %v, 应在给的时限 (0.5 秒) 附近返回", d)
	}
}

// 测试里发出去的敏感值: 每个都是独一无二的串, 出现在导出的任何地方都算泄漏。
const (
	secretChallenge = "challenge-SECRET-a1"
	secretState1    = "state-SECRET-b2"
	secretCode      = "code-SECRET-c3"
	secretState2    = "state-SECRET-d4"
	secretFedCookie = "fedcookie-SECRET-e5"
	secretBearer    = "bearer-SECRET-f6"
	secretFormCode  = "formcode-SECRET-g7"
	secretClientSec = "clientsecret-SECRET-h8"
	secretRefresh   = "refresh-SECRET-i9"
	secretCookie    = "cookie-SECRET-j0"
	secretTicket    = "ticket-SECRET-k1"
	userAgent       = "UA-MARKER-not-for-export"
	forgedXFF       = "192.0.2.99"
	remoteTraceID   = "4bf92f3577b34da6a3ce929d0e0e4736"
)

// tracedStack 与生产同形的入口: server.Wrap + 追踪, 路由只回 200。
// 返回导出端 (过滤之后) 与过滤之前的记录器。
func tracedStack(t *testing.T) (http.Handler, *Tracing, *tracetest.InMemoryExporter, *tracetest.SpanRecorder) {
	t.Helper()
	exported := tracetest.NewInMemoryExporter()
	raw := tracetest.NewSpanRecorder()
	tr := newTracing(exported, resource.Empty(), raw)
	t.Cleanup(func() { _ = tr.Shutdown(context.Background()) })
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request) {
		slog.InfoContext(r.Context(), "业务日志")
		_, _ = w.Write([]byte("ok"))
	}
	for _, p := range []string{"GET /authorize", "GET /federation/{provider}/callback", "GET /userinfo", "POST /token", "GET /consent"} {
		mux.HandleFunc(p, ok)
	}
	return server.Wrap(mux, server.Options{Trace: tr.Middleware}), tr, exported, raw
}

func sensitiveRequests() []*http.Request {
	var reqs []*http.Request
	add := func(r *http.Request) {
		r.RemoteAddr = "198.51.100.4:5000"
		r.Header.Set("User-Agent", userAgent)
		r.Header.Set("X-Forwarded-For", forgedXFF)
		r.Header.Set("Traceparent", "00-"+remoteTraceID+"-00f067aa0ba902b7-01")
		reqs = append(reqs, r)
	}
	add(httptest.NewRequest(http.MethodGet, "/authorize?client_id=app&response_type=code&code_challenge="+secretChallenge+"&state="+secretState1, nil))
	cb := httptest.NewRequest(http.MethodGet, "/federation/google/callback?code="+secretCode+"&state="+secretState2, nil)
	cb.Header.Set("Cookie", "akasha_fed_x="+secretFedCookie)
	add(cb)
	ui := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	ui.Header.Set("Authorization", "Bearer "+secretBearer)
	add(ui)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {secretFormCode}, "client_secret": {secretClientSec}, "refresh_token": {secretRefresh}}
	tok := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	tok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tok.Header.Set("Cookie", "c="+secretCookie)
	add(tok)
	add(httptest.NewRequest(http.MethodGet, "/consent?ticket="+secretTicket, nil))
	return reqs
}

// dumpSpan 一个 span 导出的全部内容 (名字、属性、事件、link、状态) 的文字形式。
func dumpSpan(s tracetest.SpanStub) string {
	var b strings.Builder
	fmt.Fprintf(&b, "name=%s status=%v %q\n", s.Name, s.Status.Code, s.Status.Description)
	for _, kv := range s.Attributes {
		fmt.Fprintf(&b, "attr %s => %s\n", kv.Key, kv.Value.Emit())
	}
	for _, ev := range s.Events {
		fmt.Fprintf(&b, "event %s %v\n", ev.Name, ev.Attributes)
	}
	for _, l := range s.Links {
		fmt.Fprintf(&b, "link %s %v\n", l.SpanContext.TraceID(), l.Attributes)
	}
	return b.String()
}

func attrOf(attrs []attribute.KeyValue, key string) (string, bool) {
	for _, kv := range attrs {
		if string(kv.Key) == key {
			return kv.Value.Emit(), true
		}
	}
	return "", false
}

// TestTracing_敏感内容不出进程 ⭐ 对带授权码、state、令牌、cookie、ticket、表单的请求各发一次:
// 导出的全部 span (名字、属性、事件、link) 里都没有这些值、没有查询串, 也没有 url.query /
// url.full / user_agent.original。client.address 是解析后的来源 (伪造的 X-Forwarded-For 不采信);
// span 名与 http.route 是路由模式; 带上请求编号; 进来的 traceparent 只记成 link。
func TestTracing_敏感内容不出进程(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(&logBuf, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h, tr, exported, raw := tracedStack(t)
	var requestIDs []string
	for _, r := range sensitiveRequests() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", r.URL.Path, w.Code)
		}
		requestIDs = append(requestIDs, w.Header().Get(server.RequestIDHeader))
	}
	if err := tr.provider.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	spans := exported.GetSpans()
	if len(spans) != 5 {
		t.Fatalf("导出了 %d 个 span, 应为 5 个", len(spans))
	}

	secrets := []string{secretChallenge, secretState1, secretCode, secretState2, secretFedCookie, secretBearer,
		secretFormCode, secretClientSec, secretRefresh, secretCookie, secretTicket, userAgent, forgedXFF,
		"SECRET", "?", "code=", "state=", "ticket="}
	wantNames := []string{"GET /authorize", "GET /federation/{provider}/callback", "GET /userinfo", "POST /token", "GET /consent"}
	for i, s := range spans {
		dump := dumpSpan(s)
		for _, v := range secrets {
			if strings.Contains(dump, v) {
				t.Errorf("span %d 导出了不该有的 %q:\n%s", i, v, dump)
			}
		}
		for _, key := range []string{"url.query", "url.full", "user_agent.original", "http.request.header.authorization", "http.request.header.cookie"} {
			if _, ok := attrOf(s.Attributes, key); ok {
				t.Errorf("span %d 不该有属性 %s", i, key)
			}
		}
		if s.Name != wantNames[i] {
			t.Errorf("span %d 名字 = %q, 应为 %q", i, s.Name, wantNames[i])
		}
		if route, _ := attrOf(s.Attributes, "http.route"); route != strings.SplitN(wantNames[i], " ", 2)[1] {
			t.Errorf("span %d http.route = %q", i, route)
		}
		if addr, _ := attrOf(s.Attributes, "client.address"); addr != "198.51.100.4" {
			t.Errorf("span %d client.address = %q, 应为解析后的来源 198.51.100.4", i, addr)
		}
		if id, _ := attrOf(s.Attributes, string(RequestIDKey)); id != requestIDs[i] {
			t.Errorf("span %d 请求编号 = %q, 应为响应头里的 %q", i, id, requestIDs[i])
		}
		// 进来的 traceparent: 不当成父 (新的根、新的 trace id), 只记成 link
		if s.Parent.IsValid() || s.SpanContext.TraceID().String() == remoteTraceID {
			t.Errorf("span %d 把进来的 traceparent 当成了父", i)
		}
		if len(s.Links) != 1 || s.Links[0].SpanContext.TraceID().String() != remoteTraceID {
			t.Errorf("span %d 应把进来的 traceparent 记成一个 link: %v", i, s.Links)
		}
	}

	// 阳性对照: 过滤之前的 span 里确实有 user_agent.original —— 导出里没有它, 是名单拿掉的
	ended := raw.Ended()
	if len(ended) != 5 {
		t.Fatalf("记录器看到 %d 个 span", len(ended))
	}
	if ua, ok := attrOf(ended[0].Attributes(), "user_agent.original"); !ok || ua != userAgent {
		t.Errorf("过滤之前应有 otelhttp 放的 user_agent.original (阳性对照): %q %v", ua, ok)
	}

	// 访问日志与业务日志带上这个 span 的 trace id
	traceIDs := map[string]bool{}
	for _, s := range spans {
		traceIDs[s.SpanContext.TraceID().String()] = true
	}
	var access, biz int
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["event"] == server.EventAccess || m["msg"] == "业务日志" {
			if !traceIDs[fmt.Sprint(m["trace_id"])] || m["span_id"] == nil {
				t.Errorf("日志应带本次请求 span 的 trace_id 与 span_id: %v", m)
			}
			if m["event"] == server.EventAccess {
				access++
			} else {
				biz++
			}
		}
	}
	if access != 5 || biz != 5 {
		t.Errorf("访问日志 %d 条、业务日志 %d 条, 应各 5 条", access, biz)
	}
}

// TestTracing_可信代理的来源 client.address 跟着本服务的可信代理规则走: 可信代理转来的用头里的地址。
func TestTracing_可信代理的来源(t *testing.T) {
	exported := tracetest.NewInMemoryExporter()
	tr := newTracing(exported, resource.Empty())
	proxy, err := server.NewTrustedProxy("X-Forwarded-For", []string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	h := server.Wrap(http.NewServeMux(), server.Options{Trace: tr.Middleware, Proxy: proxy})
	r := httptest.NewRequest(http.MethodGet, "/jwks", nil)
	r.RemoteAddr = "203.0.113.5:1"
	r.Header.Set("X-Forwarded-For", "192.0.2.10, 198.51.100.77")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if err := tr.provider.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	spans := exported.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("%d 个 span", len(spans))
	}
	// otelhttp 自己会取最左边的 192.0.2.10; 本服务的规则是从右往左第一个不可信的
	if addr, _ := attrOf(spans[0].Attributes, "client.address"); addr != "198.51.100.77" {
		t.Errorf("client.address = %q, 应为 198.51.100.77", addr)
	}
	// 没匹配上路由: span 名只有方法, 没有 http.route
	if spans[0].Name != "GET" {
		t.Errorf("没匹配上路由时 span 名 = %q", spans[0].Name)
	}
	if _, ok := attrOf(spans[0].Attributes, "http.route"); ok {
		t.Error("没匹配上路由时不该有 http.route")
	}
}

// TestAllowListExporter 名单之外的属性 (span 的、事件的、link 的) 都不导出; 别的内容原样。
func TestAllowListExporter(t *testing.T) {
	exported := tracetest.NewInMemoryExporter()
	stub := tracetest.SpanStub{
		Name: "s",
		Attributes: []attribute.KeyValue{attribute.String("url.path", "/keep"), attribute.String("url.query", "drop=1"),
			attribute.String("user_agent.original", "drop"), attribute.String("custom", "drop")},
		Events: []sdktrace.Event{{Name: "e", Attributes: []attribute.KeyValue{
			attribute.String("url.full", "drop"), attribute.String("url.scheme", "https")}}},
		Links: []sdktrace.Link{{Attributes: []attribute.KeyValue{
			attribute.String("custom", "drop"), attribute.Int("http.response.status_code", 200)}}},
	}
	if err := (allowListExporter{next: exported}).ExportSpans(context.Background(), []sdktrace.ReadOnlySpan{stub.Snapshot()}); err != nil {
		t.Fatal(err)
	}
	s := exported.GetSpans()[0]
	if s.Name != "s" || len(s.Attributes) != 1 || s.Attributes[0].Key != "url.path" {
		t.Errorf("span 属性应只剩 url.path: %s %v", s.Name, s.Attributes)
	}
	if len(s.Events) != 1 || s.Events[0].Name != "e" || len(s.Events[0].Attributes) != 1 || s.Events[0].Attributes[0].Key != "url.scheme" {
		t.Errorf("事件属性应只剩 url.scheme: %v", s.Events)
	}
	if len(s.Links) != 1 || len(s.Links[0].Attributes) != 1 || s.Links[0].Attributes[0].Key != "http.response.status_code" {
		t.Errorf("link 属性应只剩 http.response.status_code: %v", s.Links)
	}
}

// TestTracing_子span不改请求上下文 handler 里再开的子 span 不改写服务端 span 记进请求上下文的东西
// (trace id、路由钩子): 路由仍写在服务端 span 上, 日志仍带服务端 span 的编号。
func TestTracing_子span不改请求上下文(t *testing.T) {
	exported := tracetest.NewInMemoryExporter()
	tr := newTracing(exported, resource.Empty())
	mux := http.NewServeMux()
	var seenSpanID string
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		_, child := tr.provider.Tracer("test").Start(r.Context(), "child")
		child.End()
		seenSpanID = server.RequestInfoFrom(r.Context()).SpanID
	})
	h := server.Wrap(mux, server.Options{Trace: tr.Middleware})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/authorize", nil))
	if err := tr.provider.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var serverSpan tracetest.SpanStub
	for _, s := range exported.GetSpans() {
		if !s.Parent.IsValid() {
			serverSpan = s
		}
	}
	if route, _ := attrOf(serverSpan.Attributes, "http.route"); route != "/authorize" {
		t.Errorf("服务端 span 的 http.route = %q, 应为 /authorize", route)
	}
	if seenSpanID != serverSpan.SpanContext.SpanID().String() {
		t.Errorf("请求上下文里的 span id 被子 span 改写了: %s, 服务端 span 是 %s", seenSpanID, serverSpan.SpanContext.SpanID())
	}
}
