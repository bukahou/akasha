package federation

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/login"
)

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
