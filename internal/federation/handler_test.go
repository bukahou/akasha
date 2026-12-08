package federation

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/login"
)

// newTestHandler 构造联邦端点; 没给的地址用与装配处相同的 (由 login 包生成)。
func newTestHandler(t testing.TB, d Deps) *Handler {
	t.Helper()
	if d.LoginURL == nil {
		d.LoginURL = login.PageURL
	}
	if d.AuthenticatedURL == "" {
		d.AuthenticatedURL = login.AuthenticatedURL()
	}
	h, err := NewHandler(d)
	if err != nil {
		t.Fatalf("构造联邦端点失败: %v", err)
	}
	return h
}

// TestNewHandler_地址必填 没给登录页或说明页地址的联邦端点建不起来。
func TestNewHandler_地址必填(t *testing.T) {
	for name, d := range map[string]Deps{
		"缺登录页": {AuthenticatedURL: login.AuthenticatedURL()},
		"缺说明页": {LoginURL: login.PageURL},
	} {
		if _, err := NewHandler(d); err == nil {
			t.Errorf("%s: 建成了", name)
		}
	}
}

// TestStartURL 登录页按钮的地址: 与路由同一个前缀与段名, next 按查询参数编码 (空的也带上参数名)。
func TestStartURL(t *testing.T) {
	for next, want := range map[string]string{
		"/authorize?client_id=x&state=a\"b": "/federation/google/start?next=%2Fauthorize%3Fclient_id%3Dx%26state%3Da%22b",
		"":                                  "/federation/google/start?next=",
	} {
		if got := StartURL("google", next); got != want {
			t.Errorf("StartURL(google, %q) = %q, 期望 %q", next, got, want)
		}
	}
	// 生成的地址确实落在 start 路由上
	mux := http.NewServeMux()
	matched := ""
	mux.HandleFunc(routeStart, func(_ http.ResponseWriter, r *http.Request) { matched = r.PathValue("provider") })
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, StartURL("google", "/authorize?x=1"), nil))
	if matched != "google" {
		t.Errorf("StartURL 生成的地址没有落在 start 路由上 (provider=%q)", matched)
	}
}

// TestFailBack_PreservesNext 失败回登录页时必须把 next 带上。
//
// 不带的话: 用户在 Google 误点一次"取消" → 回到无 next 的登录页 → 再登成功
// 也只能落到"请从应用发起登录"的说明页, 必须回下游整个重来。
// 这条路径用户自己查不出问题在哪。
func TestFailBack_PreservesNext(t *testing.T) {
	const next = "/authorize?client_id=geass&response_type=code"

	w := httptest.NewRecorder()
	failBack(w, httptest.NewRequest(http.MethodGet, "/federation/google/callback", nil), login.PageURL, ReasonCancelled, next)

	loc := w.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("回跳地址不是合法 URL: %q", loc)
	}
	if got := u.Query().Get("next"); got != next {
		t.Errorf("回跳丢了 next: 得到 %q, 期望 %q\n  用户重试成功后将无法回到原应用", got, next)
	}
	if got := u.Query().Get("error"); got != "cancelled" {
		t.Errorf("原因码 = %q, 期望 cancelled", got)
	}

	// 拿不到 next 时不应留下空参数
	w2 := httptest.NewRecorder()
	failBack(w2, httptest.NewRequest(http.MethodGet, "/x", nil), login.PageURL, ReasonState, "")
	if u2, _ := url.Parse(w2.Header().Get("Location")); u2.Query().Has("next") {
		t.Error("next 为空时仍写了 next= 参数")
	}
}

// TestRegistryNames_Sorted map 迭代顺序随机, 不排序则登录页按钮位置会随重启变化。
func TestRegistryNames_Sorted(t *testing.T) {
	reg := NewRegistry(stubProvider("google"), stubProvider("github"), stubProvider("apple"))
	got := reg.Names()
	want := []string{"apple", "github", "google"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Names() = %v, 期望按字典序 %v —— 否则按钮顺序每次重启都可能变", got, want)
		}
	}
}

// stubProvider 只为测注册表, 不实现真实交互。
type stubProvider string

func (s stubProvider) Name() string { return string(s) }
func (s stubProvider) Begin(http.ResponseWriter, string) (string, error) {
	return "", nil
}
func (s stubProvider) Complete(http.ResponseWriter, *http.Request) (account.UpstreamIdentity, string, error) {
	return account.UpstreamIdentity{}, "", nil
}
func (s stubProvider) Ready() error { return nil }

// TestFailBack_地址形状 回登录页的地址: error 在前、next 在后, 两者都按查询参数编码。
func TestFailBack_地址形状(t *testing.T) {
	w := httptest.NewRecorder()
	failBack(w, httptest.NewRequest(http.MethodGet, "/x", nil), login.PageURL, ReasonCancelled, "/authorize?client_id=a&state=b c")
	if got, want := w.Header().Get("Location"), "/login?error=cancelled&next=%2Fauthorize%3Fclient_id%3Da%26state%3Db+c"; got != want {
		t.Errorf("Location = %q, 期望 %q", got, want)
	}
}

// fakePages 记下被要求显示的页面。
type fakePages struct{ shown []string }

func (p *fakePages) UnknownProvider(w http.ResponseWriter, _ *http.Request) {
	p.shown = append(p.shown, "unknown-provider")
	w.WriteHeader(http.StatusNotFound)
}

func (p *fakePages) ServerError(w http.ResponseWriter, _ *http.Request, _ string) {
	p.shown = append(p.shown, "server-error")
	w.WriteHeader(http.StatusInternalServerError)
}

// TestHandler_给人看的错误页 不认识的上游名: 有注入的页面就由它显示 (多语言), 没有时回纯文本。
func TestHandler_给人看的错误页(t *testing.T) {
	pages := &fakePages{}
	for _, d := range []Deps{{Registry: NewRegistry(), Pages: pages}, {Registry: NewRegistry()}} {
		mux := http.NewServeMux()
		newTestHandler(t, d).Register(mux)
		for _, path := range []string{"/federation/nonexistent/start", "/federation/nonexistent/callback?code=x"} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusNotFound {
				t.Errorf("%s: 状态码 %d", path, w.Code)
			}
			if d.Pages == nil && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
				t.Errorf("%s: 没注入页面时应回纯文本", path)
			}
		}
	}
	if len(pages.shown) != 2 || pages.shown[0] != "unknown-provider" {
		t.Errorf("注入的页面被要求显示: %v", pages.shown)
	}
}
