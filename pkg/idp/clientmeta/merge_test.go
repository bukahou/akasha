package clientmeta

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// gatedServer 收到请求后等 release 被调才回答的客户端文档服务器 (测试半路失败时也会放行, 免得关服务器时一直等)。
func gatedServer(t *testing.T, status int) (srv *clientmetatest.Server, entered chan struct{}, release func()) {
	t.Helper()
	srv = clientmetatest.NewServer(t)
	entered = make(chan struct{}, 100)
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-gate
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(validDoc))
	})
	return srv, entered, release
}

type findResult struct {
	client *client.Client
	err    error
}

// joinCtx 等别人取文档的请求会去看自己有没有被取消 (Done), 这时已经排上队了。
type joinCtx struct {
	context.Context
	joined chan<- struct{}
}

func (c joinCtx) Done() <-chan struct{} {
	c.joined <- struct{}{}
	return c.Context.Done()
}

func (d *Directory) findAsync(ctx context.Context, clientID string) <-chan findResult {
	out := make(chan findResult, 1)
	go func() {
		c, err := d.FindByClientID(ctx, clientID)
		out <- findResult{c, err}
	}()
	return out
}

// join 发起一个请求, 等到它排上队 (正在等别人那一次取文档) 才返回。
func (d *Directory) join(t *testing.T, ctx context.Context, clientID string) <-chan findResult {
	t.Helper()
	joined := make(chan struct{}, 10)
	out := d.findAsync(joinCtx{ctx, joined}, clientID)
	select {
	case <-joined:
	case got := <-out:
		t.Fatalf("没有等别人那一次, 直接得到 (%v, %v)", got.client, got.err)
	case <-time.After(5 * time.Second):
		t.Fatal("没有排上队")
	}
	return out
}

func await(t *testing.T, what string, ch <-chan findResult) findResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: 没有等到结果", what)
		return findResult{}
	}
}

// 同一个客户端的并发请求只取一次文档: 结果 (成功或失败) 大家一样, 也只算一次取文档的配额。
func TestDirectory_并发请求合并成一次取文档(t *testing.T) {
	for name, status := range map[string]int{"成功": http.StatusOK, "失败": http.StatusInternalServerError} {
		t.Run(name, func(t *testing.T) {
			srv, entered, release := gatedServer(t, status)
			d := newTestDirectory(t, srv, nil, Options{SourceFetchRule: ratelimit.Rule{Rate: 0.0001, Burst: 1}})
			results := []<-chan findResult{d.findAsync(t.Context(), testDocURL)}
			<-entered
			for range 9 {
				results = append(results, d.join(t, t.Context(), testDocURL))
			}
			release()
			var first findResult
			for i, ch := range results {
				got := await(t, "等着的请求", ch)
				if i == 0 {
					first = got
				}
				if (status == http.StatusOK) != (got.err == nil) || got.client != first.client || !errors.Is(got.err, first.err) {
					t.Errorf("第 %d 个得到 (%v, %v), 第一个是 (%v, %v)", i+1, got.client, got.err, first.client, first.err)
				}
			}
			if srv.Hits() != 1 {
				t.Errorf("取了 %d 次, 期望 1 次", srv.Hits())
			}
			if len(d.inflight) != 0 {
				t.Errorf("取完之后还留着 %d 条正在取的记录", len(d.inflight))
			}
		})
	}
}

// 别的客户端不用等这一个。
func TestDirectory_不同的客户端各取各的(t *testing.T) {
	srv, entered, release := gatedServer(t, http.StatusInternalServerError)
	d := newTestDirectory(t, srv, nil, Options{})
	a, b := d.findAsync(t.Context(), testDocURL), d.findAsync(t.Context(), testDocURL+"-other")
	<-entered
	<-entered
	release()
	await(t, "第一个客户端", a)
	await(t, "第二个客户端", b)
	if srv.Hits() != 2 {
		t.Errorf("取了 %d 次, 期望各 1 次", srv.Hits())
	}
}

// 一个请求取消不影响别人: 等着的取消了自己先走; 去取的那一个取消了, 取文档照样做完, 等着的照样得到结果。
func TestDirectory_一个请求取消不影响别人(t *testing.T) {
	srv, entered, release := gatedServer(t, http.StatusOK)
	d := newTestDirectory(t, srv, nil, Options{})
	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leader := d.findAsync(leaderCtx, testDocURL)
	<-entered
	waiterCtx, cancelWaiter := context.WithCancel(t.Context())
	leaving, staying := d.join(t, waiterCtx, testDocURL), d.join(t, t.Context(), testDocURL)
	cancelWaiter()
	if got := await(t, "取消了的等待者", leaving); !errors.Is(got.err, context.Canceled) || !asMetadataError(t, got.err).Transient {
		t.Errorf("取消了的等待者得到 (%v, %v)", got.client, got.err)
	}
	cancelLeader()
	release()
	if got := await(t, "没取消的等待者", staying); got.err != nil || got.client == nil {
		t.Errorf("去取的那个请求取消之后, 等着的得到 (%v, %v)", got.client, got.err)
	}
	await(t, "去取的那一个", leader)
	if srv.Hits() != 1 {
		t.Errorf("取了 %d 次, 期望 1 次", srv.Hits())
	}
}

// 取文档时 panic: 等着的得到暂时性的失败, 不会一直等下去; 之后照样能再取。
func TestDirectory_取文档panic不卡住别人(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.ServeJSON(validDoc, "")
	entered, release := make(chan struct{}, 1), make(chan struct{})
	broken := true
	var mu sync.Mutex
	d := newTestDirectory(t, srv, nil, Options{})
	d.fetchDocument = func(ctx context.Context, clientID string) (*client.Client, time.Duration, *fetchError) {
		mu.Lock()
		fail := broken
		mu.Unlock()
		if fail {
			entered <- struct{}{}
			<-release
			panic("取文档的缺陷")
		}
		return d.fetchClient(ctx, clientID)
	}
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		_, _ = d.FindByClientID(t.Context(), testDocURL)
	}()
	<-entered
	waiter := d.join(t, t.Context(), testDocURL)
	close(release)
	if got := await(t, "等着的请求", waiter); got.err == nil || !asMetadataError(t, got.err).Transient {
		t.Errorf("等着的得到 (%v, %v), 期望暂时性的失败", got.client, got.err)
	}
	if <-panicked == nil {
		t.Error("panic 被吞掉了: 它应当照旧交给外层处理")
	}
	mu.Lock()
	broken = false
	mu.Unlock()
	if c, err := d.FindByClientID(t.Context(), testDocURL); err != nil || c == nil {
		t.Errorf("之后再取: (%v, %v)", c, err)
	}
}
