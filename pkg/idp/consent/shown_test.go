package consent

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func (f *fixture) setScope(scope string) {
	f.op.prompt.Scope = scope
	f.op.prompt.Scopes = nil
	for _, name := range strings.Fields(scope) {
		f.op.prompt.Scopes = append(f.op.prompt.Scopes, ScopeInfo{Name: name})
	}
}

func (f *fixture) grantedScopes(t *testing.T) []string {
	t.Helper()
	recs, err := f.store.ActiveFor(t.Context(), "42", "tp", testResource)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.Scope)
	}
	return out
}

// 页面打开之后登记变了: 点「允许」不记下没显示过的范围, 按新的重新显示一次; 在新的页面上点允许才记。
func TestConsent_只记页面上显示过的范围(t *testing.T) {
	for name, tc := range map[string]struct {
		shown, now string
		again      bool
	}{
		"多了一项":      {"api.read", "api.read api.write", true},
		"换了一项":      {"api.read", "api.write", true},
		"变成不分范围":    {"api.read", "", true},
		"原来不分范围":    {"", "api.read", true},
		"没变":        {"api.read api.write", "api.read api.write", false},
		"少了一项":      {"api.read api.write", "api.read", false},
		"一直都不分范围":   {"", "", false},
		"名字是另一个的前缀": {"api.readwrite", "api.read", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setScope(tc.shown)
			id, c := f.ask(t, "42")
			form := url.Values{"ticket": {id}, "csrf": {csrfOf(t, f.show(id, "", c).Body.String())}, "decision": {"allow"}}
			f.setScope(tc.now)
			w := f.submit(form, c)
			if !tc.again {
				if got := f.grantedScopes(t); w.Code != http.StatusFound || len(f.op.approved) != 1 || len(got) != 1 || got[0] != tc.now {
					t.Errorf("%d, 签码 %v, 记下 %q; 期望直接完成", w.Code, f.op.approved, got)
				}
				return
			}
			if got := f.grantedScopes(t); len(got) != 0 || len(f.op.approved) != 0 {
				t.Fatalf("记下了没显示过的范围 %q, 签码 %v", got, f.op.approved)
			}
			if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "/consent?ticket="+id || len(w.Result().Cookies()) != 0 {
				t.Fatalf("%d %s, cookie %v; 期望回到同意页, 凭证留着", w.Code, loc, w.Result().Cookies())
			}
			form.Set("csrf", csrfOf(t, f.show(id, "", c).Body.String()))
			w = f.submit(form, c)
			if got := f.grantedScopes(t); w.Code != http.StatusFound || len(f.op.approved) != 1 || len(got) != 1 || got[0] != tc.now {
				t.Errorf("在新的页面上点允许: %d, 签码 %v, 记下 %q", w.Code, f.op.approved, got)
			}
		})
	}
}

// 拒绝不受影响: 登记变了照样拒绝。显示过的范围被改动、写坏的不认。
func TestConsent_登记变了照样能拒绝(t *testing.T) {
	f := newFixture(t)
	id, c := f.ask(t, "42")
	csrf := csrfOf(t, f.show(id, "", c).Body.String())
	f.setScope("api.read api.write")
	for _, bad := range []string{csrf + "0", csrf[:64] + "zz", csrf[:64] + "00"} {
		if w := f.submit(url.Values{"ticket": {id}, "csrf": {bad}, "decision": {"allow"}}, c); w.Code != http.StatusBadRequest {
			t.Errorf("写坏的字段 %q: %d, 期望 400", bad[64:], w.Code)
		}
	}
	if w := f.submit(url.Values{"ticket": {id}, "csrf": {csrf}, "decision": {"deny"}}, c); w.Code != http.StatusFound || len(f.op.denied) != 1 {
		t.Errorf("拒绝: %d, %v", w.Code, f.op.denied)
	}
	if got := f.grantedScopes(t); len(got) != 0 {
		t.Errorf("记下了 %q", got)
	}
}
