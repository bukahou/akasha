package federation

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/server"
)

// 上游的发现文档在后台取: 取不到时服务照常运行, 只有用这个上游登录不可用;
// 取到之后自动恢复。上游是本地的假服务, 一开始回 503, 之后正常。

// waitFor 每 5ms 查一次 cond, 超过 timeout 仍不成立就让测试失败。
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等了 %v 仍未等到: %s", timeout, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// readiness 用与 main 相同的方式挂上就绪检查: 数据库 (必需, 这里恒通过) + 上游 (非必需)。
func readiness(p *OIDCProvider) *http.ServeMux {
	mux := http.NewServeMux()
	server.NewHealth(
		server.Check{Name: "database", Probe: func(context.Context) error { return nil }},
		server.Check{Name: "upstream-" + p.Name(), Optional: true, Probe: func(context.Context) error { return p.Ready() }},
	).Register(mux)
	return mux
}

func probe(mux *http.ServeMux) (int, string) {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return w.Code, w.Body.String()
}

// TestDiscovery_上游先取不到后取到 ⭐ 启动时上游不可达: 服务照常, 登录入口给出明确的结局,
// 就绪检查仍是 200 (只标明这一项); 上游恢复后自动可用。
func TestDiscovery_上游先取不到后取到(t *testing.T) {
	f := newFedHandler(t, nil)
	f.upstream.setDiscoveryDown(true)
	f.provider.retry = retryPolicy{initial: 5 * time.Millisecond, max: 20 * time.Millisecond}
	health := readiness(f.provider)

	// 启动时的那一次: 失败, 但不是致命错误
	if err := f.provider.Discover(t.Context()); err == nil {
		t.Fatal("上游回 503 时 Discover 应当失败")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		f.provider.RunDiscovery(ctx)
		close(done)
	}()
	waitFor(t, 2*time.Second, "后台重试了几次", func() bool { d, _ := f.upstream.hits(); return d >= 3 })

	// 期间: 点「用这个上游登录」→ 回登录页说明暂时不可用, next 留着 (稍后直接重试)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/federation/fake/start?next=%2Fauthorize%3Fclient_id%3Dgeass", nil))
	loc := locationOf(t, w)
	if w.Code != http.StatusFound || loc.Path != "/login" || loc.Query().Get("error") != ReasonUnavailable {
		t.Errorf("不可用期间 start → %d %s, 期望 302 /login?error=unavailable", w.Code, loc)
	}
	if loc.Query().Get("next") != fixtureNext {
		t.Errorf("不可用期间没保住 next: %q", loc.Query().Get("next"))
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("不可用期间写了状态 cookie")
	}
	// 期间: 回调 (例如别的实例发起的往返) → 同样回登录页说明
	if u := locationOf(t, f.callback("code=x&state=y")); u.Query().Get("error") != ReasonUnavailable {
		t.Errorf("不可用期间 callback → %s, 期望 error=unavailable", u)
	}
	// 期间: 就绪检查仍是 200, 只标明上游未就绪 (503 会让负载均衡把整个实例摘掉)
	if code, body := probe(health); code != http.StatusOK || body != "ready (degraded: upstream-fake)" {
		t.Errorf("不可用期间 /readyz = %d %q, 期望 200 并标明 upstream-fake", code, body)
	}

	// 上游恢复: 后台取到之后自己停下
	f.upstream.setDiscoveryDown(false)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("上游恢复后 RunDiscovery 没有结束")
	}
	if err := f.provider.Ready(); err != nil {
		t.Fatalf("上游恢复后仍不可用: %v", err)
	}
	if code, body := probe(health); code != http.StatusOK || body != "ready" {
		t.Errorf("恢复后 /readyz = %d %q", code, body)
	}
	// 恢复后: 正常送去上游授权页, 回调照常走到换票 (state 校验通过)
	f.start(t, fixtureNext)
	if u := locationOf(t, f.callback("state="+f.state)); u.Query().Get("error") != ReasonUpstream {
		t.Errorf("恢复后缺 code 的回调 → %s, 期望走到 upstream (说明 state 校验已通过)", u)
	}
}

// TestDiscovery_有节制地重试并受取消约束 上游一直不可达: 重试间隔翻倍 (不打满上游),
// ctx 取消后立即停下。
func TestDiscovery_有节制地重试并受取消约束(t *testing.T) {
	f := newFedHandler(t, nil)
	f.upstream.setDiscoveryDown(true)
	f.provider.retry = retryPolicy{initial: 10 * time.Millisecond, max: 40 * time.Millisecond}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.provider.RunDiscovery(ctx)
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ctx 取消后 RunDiscovery 没有停下")
	}
	hits, _ := f.upstream.hits()
	// 间隔 10, 20, 40, 40, … ms: 300ms 内约 9 次; 不退避的话是成百上千次
	if hits < 3 || hits > 15 {
		t.Errorf("300ms 内取了 %d 次发现文档, 期望 3–15 次 (有退避)", hits)
	}
	time.Sleep(50 * time.Millisecond)
	if after, _ := f.upstream.hits(); after != hits {
		t.Errorf("停下之后又取了 %d 次", after-hits)
	}
	if !errors.Is(f.provider.Ready(), ErrUpstreamUnavailable) {
		t.Error("一直没取到, Ready 却不报不可用")
	}
}

// TestDiscovery_取到之后不再访问上游 已经取到过: Discover 与 RunDiscovery 都不再发请求。
func TestDiscovery_取到之后不再访问上游(t *testing.T) {
	f := newFedHandler(t, nil)
	if err := f.provider.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, _ := f.upstream.hits()
	if err := f.provider.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.provider.RunDiscovery(t.Context())
	if after, _ := f.upstream.hits(); after != before {
		t.Errorf("取到之后又请求了 %d 次发现文档", after-before)
	}
}

// TestDiscovery_等待重试期间可取消 退避等待中 ctx 取消, 立即停下, 不等到下一次重试。
func TestDiscovery_等待重试期间可取消(t *testing.T) {
	f := newFedHandler(t, nil)
	f.upstream.setDiscoveryDown(true)
	f.provider.retry = retryPolicy{initial: time.Hour, max: time.Hour}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.provider.RunDiscovery(ctx)
		close(done)
	}()
	waitFor(t, 2*time.Second, "第一次尝试", func() bool { d, _ := f.upstream.hits(); return d >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("退避等待中 ctx 取消, RunDiscovery 没有停下")
	}
}

// retryDelayRecorder 收下 RunDiscovery 每次失败时记的 retry_in (下一次重试前等多久)。
type retryDelayRecorder struct {
	mu     sync.Mutex
	delays []string
}

func (r *retryDelayRecorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *retryDelayRecorder) Handle(_ context.Context, rec slog.Record) error {
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "retry_in" {
			r.mu.Lock()
			r.delays = append(r.delays, a.Value.String())
			r.mu.Unlock()
		}
		return true
	})
	return nil
}

func (r *retryDelayRecorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *retryDelayRecorder) WithGroup(string) slog.Handler      { return r }

func (r *retryDelayRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.delays)
}

// TestDiscovery_重试间隔翻倍到上限为止 上游一直不可达: 间隔从 initial 起每次翻倍, 到 max 之后
// 不再增长。不封顶的话, 上游中断一阵之后要隔很久才再试一次, 它恢复了这边也迟迟用不上。
func TestDiscovery_重试间隔翻倍到上限为止(t *testing.T) {
	f := newFedHandler(t, nil)
	f.upstream.setDiscoveryDown(true)
	f.provider.retry = retryPolicy{initial: time.Millisecond, max: 4 * time.Millisecond}
	rec := &retryDelayRecorder{}
	f.provider.log = slog.New(rec)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		f.provider.RunDiscovery(ctx)
		close(done)
	}()
	waitFor(t, 5*time.Second, "失败了 6 次", func() bool { return len(rec.recorded()) >= 6 })
	cancel()
	<-done

	want := []string{"1ms", "2ms", "4ms", "4ms", "4ms", "4ms"}
	if got := rec.recorded()[:6]; !slices.Equal(got, want) {
		t.Errorf("重试间隔 = %v, 期望 %v", got, want)
	}
}
