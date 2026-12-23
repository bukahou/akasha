package sociallogin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/internal/background"
)

// flakyDiscovery 只有发现文档的上游: down 时回 503。取发现文档只核对 issuer, 不要别的端点。
func flakyDiscovery(t *testing.T, down *atomic.Bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" || down.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token",
			"jwks_uri": srv.URL + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		}); err != nil {
			t.Errorf("写发现文档失败: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// panickyHandler 日志的 handler: 收到「取发现文档失败」的记录时 panic (宿主的 handler 里的缺陷), 前 panics 次;
// 最后一次 panic 之前把上游恢复, 重启之后的那次就取得到。
type panickyHandler struct {
	next   slog.Handler
	panics *atomic.Int32
	down   *atomic.Bool
}

func (h panickyHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h panickyHandler) Handle(ctx context.Context, rec slog.Record) error {
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "event" && a.Value.String() == "federation.discovery_failed" {
			if left := h.panics.Add(-1); left >= 0 {
				if left == 0 {
					h.down.Store(false)
				}
				panic("日志 handler 里的缺陷")
			}
		}
		return true
	})
	return h.next.Handle(ctx, rec)
}

func (h panickyHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return panickyHandler{next: h.next.WithAttrs(attrs), panics: h.panics, down: h.down}
}

func (h panickyHandler) WithGroup(name string) slog.Handler {
	return panickyHandler{next: h.next.WithGroup(name), panics: h.panics, down: h.down}
}

// ⭐ Run 里取发现文档 panic (宿主的日志 handler 里的缺陷): 拦下、发事件 (算降级, 带任务名与上游名)、退避之后重启,
// 之后取到、上游就绪; 取到之后 Run 照样阻塞到 ctx 取消。
func TestRun_取发现文档panic被拦下重启(t *testing.T) {
	down := &atomic.Bool{}
	down.Store(true)
	up := flakyDiscovery(t, down)
	panics := &atomic.Int32{}
	panics.Store(2)
	var mu sync.Mutex
	var events []audit.Event
	cfg := minimalConfig()
	cfg.Upstreams = []federation.OIDCUpstream{{Name: testUpstream, IssuerURL: up.URL, ClientID: "c", ClientSecret: "s"}}
	cfg.Logger = slog.New(panickyHandler{next: slog.NewTextHandler(io.Discard, nil), panics: panics, down: down})
	cfg.Events = func(_ context.Context, e audit.Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	s, err := NewSocialLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.taskRestart = background.Backoff{Min: 5 * time.Millisecond, Max: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	probe := s.Readiness()[0].Probe
	deadline := time.Now().Add(10 * time.Second)
	for probe(ctx) != nil {
		if time.Now().After(deadline) {
			t.Fatalf("panic 之后没有重启取到发现文档 (还剩 %d 次 panic)", panics.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	got := append([]audit.Event(nil), events...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("两次 panic 应各一个事件, 得到 %+v", got)
	}
	for _, e := range got {
		if e.Kind != audit.BackgroundTaskPanicked || e.Reason != background.TaskUpstreamDiscovery || e.Provider != testUpstream || !e.Kind.Degraded() {
			t.Errorf("事件 %+v", e)
		}
	}
	select {
	case <-done:
		t.Fatal("取到发现文档之后 Run 就返回了, 期望阻塞到 ctx 取消")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消之后 Run 没有返回")
	}
}

// 上游一直取不到: Run 在退避中, ctx 取消时立刻返回。
func TestRun_取不到时取消即返回(t *testing.T) {
	down := &atomic.Bool{}
	down.Store(true)
	up := flakyDiscovery(t, down)
	cfg := minimalConfig()
	cfg.Upstreams = []federation.OIDCUpstream{{Name: testUpstream, IssuerURL: up.URL, ClientID: "c", ClientSecret: "s"}}
	cfg.Logger = slog.New(slog.DiscardHandler)
	cfg.Accounts = account.NewMemoryStore()
	s, err := NewSocialLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消之后 Run 没有返回")
	}
	if err := s.Readiness()[0].Probe(context.Background()); err == nil {
		t.Error("一直取不到的上游却就绪了")
	}
}
