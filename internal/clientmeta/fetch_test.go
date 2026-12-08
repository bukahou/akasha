package clientmeta

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/clientmeta/clientmetatest"
)

func newTestFetcher(srv *clientmetatest.Server, timeout time.Duration) *fetcher {
	return newFetcher(srv.Dial, srv.RootCAs(), timeout)
}

// TestFetch_防护 取文档的每一条防护各一个反例, 以及合格时的对照。
func TestFetch_防护(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	f := newTestFetcher(srv, 0)
	ctx := t.Context()

	t.Run("对照: 200 JSON 取到", func(t *testing.T) {
		srv.ServeJSON(validDoc, "max-age=600")
		got, ferr := f.fetch(ctx, testDocURL)
		if ferr != nil {
			t.Fatalf("合格的响应被拒: %v", ferr)
		}
		if string(got.body) != validDoc || got.cacheFor != 10*time.Minute || !got.hasCacheFor {
			t.Errorf("取到的内容或缓存时长不对: %d 字节, %v", len(got.body), got.cacheFor)
		}
	})

	t.Run("请求里不带 cookie 与凭证, 表明身份的头是通用值", func(t *testing.T) {
		srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "tracker", Value: "1"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(validDoc))
		})
		for range 2 {
			if _, ferr := f.fetch(ctx, testDocURL); ferr != nil {
				t.Fatal(ferr)
			}
		}
		h := srv.LastHeader()
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("请求带了 cookie 或凭证: %v", h)
		}
		if h.Get("User-Agent") != fetchUserAgent || h.Get("Accept") != "application/json" {
			t.Errorf("请求头 User-Agent=%q Accept=%q", h.Get("User-Agent"), h.Get("Accept"))
		}
		for k, vs := range h {
			for _, v := range vs {
				if strings.Contains(strings.ToLower(v), "akasha") {
					t.Errorf("请求头 %s 带了本服务的名字: %q", k, v)
				}
			}
		}
	})

	t.Run("不跟随跳转", func(t *testing.T) {
		srv.Handle(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/target" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(validDoc))
				return
			}
			http.Redirect(w, r, "https://client.example.test/target", http.StatusFound)
		})
		before := srv.Hits()
		_, ferr := f.fetch(ctx, testDocURL)
		if ferr == nil || ferr.reason != reasonStatus || ferr.status != http.StatusFound || ferr.transient {
			t.Errorf("跳转应当是失败 (status 302): %+v", ferr)
		}
		if srv.Hits()-before != 1 {
			t.Errorf("跟随了跳转: 收到 %d 个请求", srv.Hits()-before)
		}
	})

	t.Run("状态码必须是 200", func(t *testing.T) {
		for status, transient := range map[int]bool{
			http.StatusNoContent: false, http.StatusNotFound: false, http.StatusForbidden: false,
			http.StatusInternalServerError: true, http.StatusServiceUnavailable: true, http.StatusTooManyRequests: true,
		} {
			srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(validDoc))
			})
			_, ferr := f.fetch(ctx, testDocURL)
			if ferr == nil || ferr.reason != reasonStatus || ferr.status != status || ferr.transient != transient {
				t.Errorf("状态码 %d: %+v (期望 transient=%v)", status, ferr, transient)
			}
		}
	})

	t.Run("只收 JSON", func(t *testing.T) {
		for _, ct := range []string{"text/html", "text/plain", "", "application/jsonx", "application/+json", "text/json", "application/x-www-form-urlencoded"} {
			srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["Content-Type"] = []string{ct}
				_, _ = w.Write([]byte(validDoc))
			})
			if _, ferr := f.fetch(ctx, testDocURL); ferr == nil || ferr.reason != reasonContentType {
				t.Errorf("Content-Type %q 没被拒: %+v", ct, ferr)
			}
		}
		for _, ct := range []string{"application/json; charset=utf-8", "application/oauth-client+json", "Application/JSON"} {
			srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", ct)
				_, _ = w.Write([]byte(validDoc))
			})
			if _, ferr := f.fetch(ctx, testDocURL); ferr != nil {
				t.Errorf("Content-Type %q 被拒: %v", ct, ferr)
			}
		}
	})

	t.Run("大小上限 5KB, 超了是失败不是截断", func(t *testing.T) {
		exact := strings.Repeat(" ", MaxDocumentBytes)
		for _, tc := range []struct {
			body    string
			chunked bool
			ok      bool
		}{
			{exact, false, true},
			{exact, true, true},
			{exact + " ", false, false},
			{exact + " ", true, false}, // 不带长度 (分块), 只能读到上限才知道
		} {
			srv.Handle(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.chunked {
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write([]byte(tc.body))
			})
			got, ferr := f.fetch(ctx, testDocURL)
			if tc.ok && (ferr != nil || len(got.body) != MaxDocumentBytes) {
				t.Errorf("正好 %d 字节 (chunked=%v) 被拒: %v", MaxDocumentBytes, tc.chunked, ferr)
			}
			if !tc.ok && (ferr == nil || ferr.reason != reasonTooLarge) {
				t.Errorf("%d 字节 (chunked=%v) 没被拒: %+v", len(tc.body), tc.chunked, ferr)
			}
		}
	})
}

// TestFetch_整体时限 对方迟迟不回: 到时限就失败 (暂时性), 不一直等。
func TestFetch_整体时限(t *testing.T) {
	srv := clientmetatest.NewServer(t)
	release := make(chan struct{})
	defer close(release)
	srv.Handle(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	f := newTestFetcher(srv, 200*time.Millisecond)
	start := time.Now()
	_, ferr := f.fetch(context.Background(), testDocURL)
	if ferr == nil || ferr.reason != reasonNetwork || !ferr.transient {
		t.Errorf("超时应当是暂时性的网络失败: %+v", ferr)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("等了 %v 才返回", elapsed)
	}

	// 响应头回得快、响应体慢慢给: 同样受总时限约束
	srv.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	start = time.Now()
	if _, ferr := f.fetch(context.Background(), testDocURL); ferr == nil || !ferr.transient {
		t.Errorf("响应体卡住应当超时失败: %+v", ferr)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("响应体卡住时等了 %v", elapsed)
	}
}

// TestCacheLifetime Cache-Control 只认 no-store、no-cache、max-age; 写坏或重复取 0。
func TestCacheLifetime(t *testing.T) {
	cases := []struct {
		header []string
		want   time.Duration
		ok     bool
	}{
		{nil, 0, false},
		{[]string{"public"}, 0, false},
		{[]string{"max-age=600"}, 10 * time.Minute, true},
		{[]string{"public, max-age=3600"}, time.Hour, true},
		{[]string{"Max-Age=60"}, time.Minute, true},
		{[]string{`max-age="120"`}, 2 * time.Minute, true},
		{[]string{"no-store"}, 0, true},
		{[]string{"max-age=600, no-cache"}, 0, true},
		{[]string{"max-age=abc"}, 0, true},
		{[]string{"max-age=-1"}, 0, true},
		{[]string{"max-age=60", "max-age=600"}, 0, true},
		{[]string{"max-age=999999999999999999"}, maxCacheFor, true},
	}
	for _, tc := range cases {
		got, ok := cacheLifetime(tc.header)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q → (%v, %v), 期望 (%v, %v)", tc.header, got, ok, tc.want, tc.ok)
		}
	}
	// 上下限
	for _, tc := range []struct {
		d    time.Duration
		has  bool
		want time.Duration
	}{
		{0, false, defaultCacheFor},
		{0, true, minCacheFor},
		{time.Minute, true, minCacheFor},
		{2 * time.Hour, true, 2 * time.Hour},
		{48 * time.Hour, true, maxCacheFor},
	} {
		if got := clampCacheFor(tc.d, tc.has); got != tc.want {
			t.Errorf("clampCacheFor(%v, %v) = %v, 期望 %v", tc.d, tc.has, got, tc.want)
		}
	}
}

// TestFetcher_客户端设置 取文档的 HTTP 客户端: 不走环境变量里的代理 (经代理时拨号检查的是代理的地址)、
// 不存 cookie、不解压 (大小按实际字节算)、限响应头大小、不跟随跳转。
func TestFetcher_客户端设置(t *testing.T) {
	f := newFetcher(publicOnlyDial(), nil, 0)
	tr, ok := f.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 是 %T", f.http.Transport)
	}
	if tr.Proxy != nil {
		t.Error("读了代理设置")
	}
	if f.http.Jar != nil {
		t.Error("带了 cookie jar")
	}
	if !tr.DisableCompression || tr.MaxResponseHeaderBytes != maxResponseHeaderBytes || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("传输设置不对: compression=%v header=%d tls=%x", !tr.DisableCompression, tr.MaxResponseHeaderBytes, tr.TLSClientConfig.MinVersion)
	}
	if f.http.CheckRedirect == nil || f.http.Timeout != fetchTimeout || f.timeout != fetchTimeout {
		t.Error("跳转或时限设置不对")
	}
}
