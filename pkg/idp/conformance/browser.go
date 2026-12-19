package conformance

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

// Browser 一个测试用的浏览器: 带 cookie, 不自动跟随跳转 (每一跳由套件或宿主的钩子看过再走)。
//
// 它返回的响应体已整个读进内存 (连接随即释放), 用 Body 读取, 可以读多次。
type Browser struct {
	client *http.Client
}

// NewBrowser 用 transport (nil = http.DefaultTransport) 建一个空 cookie 的浏览器。套件自己用它,
// 宿主在套件之外的自查 (例如经自己的页面走完一次授权) 也可以用它, 与钩子拿到的是同一种浏览器。
func NewBrowser(t *testing.T, transport http.RoundTripper) *Browser {
	t.Helper()
	return newBrowser(t, transport)
}

// newBrowser 用 transport 建一个空 cookie 的浏览器。
func newBrowser(t *testing.T, transport http.RoundTripper) *Browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("建 cookie jar 失败: %v", err)
	}
	return &Browser{client: &http.Client{
		Transport:     transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Get 浏览器打开一个地址 (顶级导航)。
func (b *Browser) Get(t *testing.T, rawURL string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	return b.do(t, req)
}

// PostForm 浏览器提交一个表单 (application/x-www-form-urlencoded)。
func (b *Browser) PostForm(t *testing.T, rawURL string, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("POST %s: %v", rawURL, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(t, req)
}

// Follow 跟随一个跳转响应 (GET 它的 Location)。不是跳转时测试失败。
func (b *Browser) Follow(t *testing.T, resp *http.Response) *http.Response {
	t.Helper()
	return b.Get(t, MustLocation(t, resp).String())
}

func (b *Browser) do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	bufferBody(t, resp)
	return resp
}

// bufferBody 把响应体整个读进内存并关闭连接; 之后 Body 可以读多次。
func bufferBody(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("读 %s 的响应体失败: %v", resp.Request.URL, err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
}

// Body 响应体的全文。对本包返回的响应可以调多次。
func Body(t *testing.T, resp *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读响应体失败: %v", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return string(raw)
}

// MustLocation 跳转响应的目标 (相对地址按请求地址解析)。不是跳转时测试失败。
func MustLocation(t *testing.T, resp *http.Response) *url.URL {
	t.Helper()
	if !isRedirect(resp.StatusCode) {
		t.Fatalf("%s 返回 %d, 期望跳转: %s", resp.Request.URL, resp.StatusCode, snippet(Body(t, resp)))
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("%s 的 Location 不合法: %v", resp.Request.URL, err)
	}
	return loc
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// snippet 响应体的开头一段 (失败信息里用)。
func snippet(s string) string {
	const max = 300
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// sameOrigin scheme 与 host (含端口) 相同。
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// sameEndpoint 去掉查询串与片段后是同一个地址 (回调地址的比对)。
func sameEndpoint(u *url.URL, raw string) bool {
	want, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return sameOrigin(u, want) && u.EscapedPath() == want.EscapedPath()
}
