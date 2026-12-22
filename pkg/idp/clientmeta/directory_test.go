package clientmeta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// fakeClock 测试里的时钟。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// generous 测试里不想被取文档次数挡住时用的上限。
var generous = ratelimit.Rule{Rate: 1000, Burst: 1000}

func newTestDirectory(t *testing.T, srv *clientmetatest.Server, clock *fakeClock, o Options) *Directory {
	t.Helper()
	if !o.Prefixes.Enabled() {
		o.Prefixes = mustPrefixes(t, "https://client.example.test/oauth/")
	}
	o.Dial, o.RootCAs = srv.Dial, srv.RootCAs()
	if clock != nil {
		o.Now = clock.now
	}
	if o.SourceFetchRule == (ratelimit.Rule{}) {
		o.SourceFetchRule = generous
	}
	if o.GlobalFetchRule == (ratelimit.Rule{}) {
		o.GlobalFetchRule = generous
	}
	d, err := NewDirectory(o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func asMetadataError(t *testing.T, err error) *client.MetadataError {
	t.Helper()
	var me *client.MetadataError
	if !errors.As(err, &me) {
		t.Fatalf("期望 *client.MetadataError, 得到 %v", err)
	}
	return me
}

// TestDirectory_只认可信前缀下的 前缀之外的一律「没登记」, 而且不向外发请求。
func TestDirectory_只认可信前缀下的(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.ServeJSON(validDoc, "")
	d := newTestDirectory(t, srv, nil, Options{})
	for _, id := range []string{
		"example-app",
		"https://client.example.test/oauth-evil/doc",
		"https://evil.example.test/oauth/doc",
		"https://client.example.test/oauth/../doc",
		"https://client.example.test/oauth/..;/doc",
		"https://client.example.test/oauth/..;a=b/evil/doc",
		"https://client.example.test/oauth/doc;v=1",
		"https://client.example.test/oauth/" + strings.Repeat("a", client.MaxClientIDLength),
	} {
		if _, err := d.FindByClientID(t.Context(), id); !errors.Is(err, client.ErrClientNotFound) {
			t.Errorf("%s: %v, 期望没登记", id, err)
		}
	}
	if srv.Hits() != 0 {
		t.Errorf("前缀之外的 client_id 引发了 %d 次取文档", srv.Hits())
	}
	// 功能关着 (没有前缀): 同一个网址也不认
	off, err := NewDirectory(Options{Dial: srv.Dial, RootCAs: srv.RootCAs()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.FindByClientID(t.Context(), testDocURL); !errors.Is(err, client.ErrClientNotFound) {
		t.Errorf("没有前缀时认了网址: %v", err)
	}
	if srv.Hits() != 0 {
		t.Error("功能关着时向外取了文档")
	}
	// 阳性对照: 前缀下的网址取到并认出
	c, err := d.FindByClientID(t.Context(), testDocURL)
	if err != nil || c.ClientID != testDocURL || srv.Hits() != 1 {
		t.Errorf("前缀下的网址没认出: %v %+v (取了 %d 次)", err, c, srv.Hits())
	}
}

// TestDirectory_缓存 按响应头缓存 (有上下限); 过期后重新取。
func TestDirectory_缓存(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	d := newTestDirectory(t, srv, clock, Options{})
	ctx := t.Context()

	srv.ServeJSON(validDoc, "max-age=1800")
	for range 3 {
		if _, err := d.FindByClientID(ctx, testDocURL); err != nil {
			t.Fatal(err)
		}
	}
	if srv.Hits() != 1 {
		t.Fatalf("缓存期内取了 %d 次", srv.Hits())
	}
	clock.advance(29 * time.Minute)
	_, _ = d.FindByClientID(ctx, testDocURL)
	if srv.Hits() != 1 {
		t.Errorf("缓存期内 (29 分钟) 重新取了")
	}
	clock.advance(2 * time.Minute)
	_, _ = d.FindByClientID(ctx, testDocURL)
	if srv.Hits() != 2 {
		t.Errorf("过了 max-age 没有重新取 (共 %d 次)", srv.Hits())
	}

	// 下限: 响应头说不缓存, 也至少缓存 minCacheFor
	other := "https://client.example.test/oauth/nocache"
	srv.ServeJSON(strings.Replace(validDoc, testDocURL, other, 1), "no-store")
	_, _ = d.FindByClientID(ctx, other)
	clock.advance(minCacheFor - time.Second)
	_, _ = d.FindByClientID(ctx, other)
	if srv.Hits() != 3 {
		t.Errorf("no-store 的文档在下限之内被重新取了 (共 %d 次)", srv.Hits())
	}
	clock.advance(2 * time.Second)
	_, _ = d.FindByClientID(ctx, other)
	if srv.Hits() != 4 {
		t.Errorf("过了下限没有重新取 (共 %d 次)", srv.Hits())
	}

	// 上限: 响应头说缓存一年, 也最多 maxCacheFor
	long := "https://client.example.test/oauth/long"
	srv.ServeJSON(strings.Replace(validDoc, testDocURL, long, 1), "max-age=31536000")
	_, _ = d.FindByClientID(ctx, long)
	clock.advance(maxCacheFor + time.Second)
	_, _ = d.FindByClientID(ctx, long)
	if srv.Hits() != 6 {
		t.Errorf("过了上限没有重新取 (共 %d 次)", srv.Hits())
	}
}

// TestDirectory_失败 失败的网址短时间内不再取; 暂时性的失败接着用旧文档, 文档没了或改坏了不用。
func TestDirectory_失败(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	d := newTestDirectory(t, srv, clock, Options{})
	ctx := t.Context()

	t.Run("失败记一会儿", func(t *testing.T) {
		missing := "https://client.example.test/oauth/missing"
		srv.Handle(http.NotFound)
		for range 5 {
			_, err := d.FindByClientID(ctx, missing)
			if me := asMetadataError(t, err); me.Reason != reasonStatus || me.Transient {
				t.Errorf("404: %+v", me)
			}
		}
		if srv.Hits() != 1 {
			t.Errorf("失败之后反复去取了 (共 %d 次)", srv.Hits())
		}
		clock.advance(failureFor + time.Second)
		_, _ = d.FindByClientID(ctx, missing)
		if srv.Hits() != 2 {
			t.Errorf("过了失败的记忆期没有重新取 (共 %d 次)", srv.Hits())
		}
	})

	t.Run("暂时性的失败接着用旧文档", func(t *testing.T) {
		srv.ServeJSON(validDoc, "max-age=600")
		if _, err := d.FindByClientID(ctx, testDocURL); err != nil {
			t.Fatal(err)
		}
		clock.advance(11 * time.Minute)
		srv.Handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		hits := srv.Hits()
		for range 3 {
			if c, err := d.FindByClientID(ctx, testDocURL); err != nil || c.ClientID != testDocURL {
				t.Errorf("对方暂时出错时没用旧文档: %v", err)
			}
		}
		if srv.Hits()-hits != 1 {
			t.Errorf("暂时出错之后反复去取了 (%d 次)", srv.Hits()-hits)
		}
		// 旧文档也有期限
		clock.advance(staleFor + time.Hour)
		if _, err := d.FindByClientID(ctx, testDocURL); err == nil {
			t.Error("旧文档用过了期限")
		}
	})

	t.Run("文档没了或改坏了: 旧的不再用", func(t *testing.T) {
		gone := "https://client.example.test/oauth/gone"
		srv.ServeJSON(strings.Replace(validDoc, testDocURL, gone, 1), "max-age=600")
		if _, err := d.FindByClientID(ctx, gone); err != nil {
			t.Fatal(err)
		}
		clock.advance(11 * time.Minute)
		srv.ServeJSON(strings.Replace(validDoc, testDocURL, "https://client.example.test/oauth/other", 1), "")
		_, err := d.FindByClientID(ctx, gone)
		if me := asMetadataError(t, err); me.Reason != reasonMismatch {
			t.Errorf("client_id 对不上: %+v", me)
		}
		// 改坏之后对方又暂时出错: 改坏之前的那份不再拿来用
		clock.advance(failureFor + time.Second)
		srv.Handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
		if _, err := d.FindByClientID(ctx, gone); err == nil {
			t.Error("文档改坏之后, 暂时出错时又用上了改坏之前的那份")
		}
		// 失败的记忆期过后对方恢复了: 重新取到
		clock.advance(failureFor + time.Second)
		srv.ServeJSON(strings.Replace(validDoc, testDocURL, gone, 1), "")
		if _, err := d.FindByClientID(ctx, gone); err != nil {
			t.Errorf("对方恢复后没重新认出: %v", err)
		}
	})

	t.Run("不往内网连", func(t *testing.T) {
		// 生产的拨号 (不注入): 主机名解析不到公网地址时失败
		real, err := NewDirectory(Options{Prefixes: mustPrefixes(t, "https://localhost/oauth/"), FetchTimeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, err = real.FindByClientID(ctx, "https://localhost/oauth/doc")
		if me := asMetadataError(t, err); me.Reason != reasonBlocked || me.Transient {
			t.Errorf("取本机的文档: %+v", me)
		}
	})
}

// TestDirectory_取文档的次数上限 按来源、按全体各一道; 被挡下的不记进失败表; 缓存命中不占次数。
func TestDirectory_取文档的次数上限(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.Handle(http.NotFound)
	source := "a"
	d := newTestDirectory(t, srv, nil, Options{
		SourceKey:       func(context.Context) string { return source },
		SourceFetchRule: ratelimit.Rule{Rate: 0.001, Burst: 3},
		GlobalFetchRule: ratelimit.Rule{Rate: 0.001, Burst: 5},
	})
	ctx := t.Context()
	fetchNew := func(i int) error {
		_, err := d.FindByClientID(ctx, fmt.Sprintf("https://client.example.test/oauth/made-up-%d", i))
		return err
	}
	for i := range 3 {
		if me := asMetadataError(t, fetchNew(i)); me.Reason != reasonStatus {
			t.Fatalf("前 3 次应当真的去取: %+v", me)
		}
	}
	if me := asMetadataError(t, fetchNew(3)); me.Reason != reasonRateLimited || !me.Transient {
		t.Errorf("按来源超了应当被挡: %+v", me)
	}
	if srv.Hits() != 3 {
		t.Errorf("被挡下的请求也向外取了 (共 %d 次)", srv.Hits())
	}
	// 换一个来源: 按来源有新配额, 但全体只剩 2 次
	source = "b"
	for i := 10; i < 12; i++ {
		if me := asMetadataError(t, fetchNew(i)); me.Reason != reasonStatus {
			t.Errorf("另一个来源应当还能取: %+v", me)
		}
	}
	if me := asMetadataError(t, fetchNew(12)); me.Reason != reasonRateLimited {
		t.Errorf("全体超了应当被挡: %+v", me)
	}
	if srv.Hits() != 5 {
		t.Errorf("共向外取了 %d 次, 期望 5", srv.Hits())
	}
	// 被挡下的那个网址没进失败表 (配额回来就能取)
	d.mu.Lock()
	_, inFailures := d.failures.get("https://client.example.test/oauth/made-up-3", time.Now())
	d.mu.Unlock()
	if inFailures {
		t.Error("被次数上限挡下的网址记进了失败表")
	}
}

// TestDirectory_编出来的网址撑不大表 落在前缀下的随便编的网址: 文档表不长, 失败表有上限。
func TestDirectory_编出来的网址撑不大表(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.Handle(http.NotFound)
	d := newTestDirectory(t, srv, nil, Options{})
	for i := range maxCachedFailures + 50 {
		_, _ = d.FindByClientID(t.Context(), fmt.Sprintf("https://client.example.test/oauth/x%d", i))
	}
	d.mu.Lock()
	docs, failures := d.docs.len(), d.failures.len()
	d.mu.Unlock()
	if docs != 0 || failures != maxCachedFailures {
		t.Errorf("文档表 %d 项、失败表 %d 项, 期望 0 与 %d", docs, failures, maxCachedFailures)
	}
}

// TestLRU 容量上限丢最久没用的; 到期的读不到。
func TestLRU(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newLRU[int](2)
	c.put("a", 1, now.Add(time.Minute))
	c.put("b", 2, now.Add(time.Minute))
	_, _ = c.get("a", now) // a 最近用过
	c.put("c", 3, now.Add(time.Minute))
	if _, ok := c.get("b", now); ok {
		t.Error("最久没用的 b 没被丢掉")
	}
	if v, ok := c.get("a", now); !ok || v != 1 {
		t.Error("最近用过的 a 被丢掉了")
	}
	if _, ok := c.get("c", now.Add(time.Minute)); ok {
		t.Error("到期的还读得到")
	}
	if c.len() != 1 {
		t.Errorf("到期的读过之后没删掉: %d 项", c.len())
	}
}

// TestOffline 后信道视图: 不取文档, 只按前缀认; 认出的客户端没有回调与登出回跳。
func TestOffline(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.ServeJSON(validDoc, "")
	d := newTestDirectory(t, srv, nil, Options{})
	off := d.Offline()
	c, err := off.FindByClientID(t.Context(), testDocURL)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsPublic() || !c.FromMetadataDocument || c.Name != "client.example.test" || c.SkipConsent {
		t.Errorf("认出的客户端不对: %+v", c)
	}
	if c.ValidateRedirectURI("http://localhost/callback") == nil || c.ValidatePostLogoutRedirectURI("https://app.example.test/") == nil {
		t.Error("后信道视图认出的客户端不该放行任何回调")
	}
	if c.VerifySecret("") != nil || c.VerifySecret("x") == nil {
		t.Error("应当按公开客户端核对 (不带 secret)")
	}
	if srv.Hits() != 0 {
		t.Errorf("后信道视图向外取了文档 (%d 次)", srv.Hits())
	}
	if _, err := off.FindByClientID(t.Context(), "https://client.example.test/oauth-evil/x"); !errors.Is(err, client.ErrClientNotFound) {
		t.Errorf("前缀之外的被认了: %v", err)
	}
}

// TestDirectory_请求取消不影响取文档 用户关掉页面 (请求被取消) 时, 取文档照样做完并记下结果,
// 不把「被取消」当成对方的失败记进失败表。
func TestDirectory_请求取消不影响取文档(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	srv.ServeJSON(validDoc, "")
	d := newTestDirectory(t, srv, nil, Options{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.FindByClientID(ctx, testDocURL); err != nil {
		t.Errorf("请求取消之后取文档失败: %v", err)
	}
	if _, err := d.FindByClientID(t.Context(), testDocURL); err != nil || srv.Hits() != 1 {
		t.Errorf("取到的结果没缓存: %v (取了 %d 次)", err, srv.Hits())
	}
}
