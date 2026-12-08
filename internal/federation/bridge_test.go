package federation

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCombineBridges 每个 next 交给认领它的那一类; 都不认领的不跳。
func TestCombineBridges(t *testing.T) {
	var got []string
	mk := func(name, prefix string) OPBridge {
		return OPBridge{
			SafeNext:       func(next string) bool { return strings.HasPrefix(next, prefix) },
			Complete:       func(http.ResponseWriter, *http.Request, string, int64) { got = append(got, name+".complete") },
			Deny:           func(http.ResponseWriter, *http.Request, string, string, string) { got = append(got, name+".deny") },
			Reauthenticate: func(string) bool { return name == "op" },
		}
	}
	b := CombineBridges(mk("op", "/authorize?"), OPBridge{
		SafeNext: func(next string) bool { return next == "/account/x" },
		Complete: func(http.ResponseWriter, *http.Request, string, int64) { got = append(got, "account.complete") },
		Deny:     func(http.ResponseWriter, *http.Request, string, string, string) { got = append(got, "account.deny") },
	}, mk("third", "/third"))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	b.Complete(httptest.NewRecorder(), r, "/authorize?a=1", 1)
	b.Complete(httptest.NewRecorder(), r, "/account/x", 1)
	b.Deny(httptest.NewRecorder(), r, "/account/x", "access_denied", "")
	b.Deny(httptest.NewRecorder(), r, "/authorize?a=1", "access_denied", "")
	if want := "op.complete account.complete account.deny op.deny"; strings.Join(got, " ") != want {
		t.Errorf("分派 = %v, 期望 %s", got, want)
	}
	if !b.Reauthenticate("/authorize?a=1") || b.Reauthenticate("/third") || b.Reauthenticate("/account/x") || b.Reauthenticate("https://evil.test/") {
		t.Error("要不要重新验证没交给认领的那一类 (没有 Reauthenticate 的、没人认领的取 false)")
	}
	for next, want := range map[string]bool{"/authorize?a=1": true, "/account/x": true, "/account/y": false, "https://evil.test/": false, "": false} {
		if b.SafeNext(next) != want {
			t.Errorf("SafeNext(%q) = %v", next, !want)
		}
	}
	// 没人认领的 next: 不调任何一类, 回登录页
	got = nil
	w := httptest.NewRecorder()
	b.Complete(w, r, "https://evil.test/", 1)
	if len(got) != 0 || !strings.HasPrefix(w.Header().Get("Location"), "/login?error=internal") {
		t.Errorf("没人认领的 next: 调了 %v, 跳到 %q", got, w.Header().Get("Location"))
	}
}
