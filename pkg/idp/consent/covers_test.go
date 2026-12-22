package consent

import "testing"

const testResource = "https://api.example.test/mcp"

// 同意过某个范围, 之后这个资源改成不分范围 (请求的范围为空 = 整个资源): 要重新问。
func TestGranted_范围变空时重新询问(t *testing.T) {
	f := newFixture(t)
	if err := f.store.Insert(t.Context(), &Record{UserID: "42", ClientID: "tp", Resource: testResource, Scope: "api.read"}); err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string]bool{"api.read": true, "": false} {
		if ok, err := f.gate.Granted(t.Context(), "42", "tp", testResource, scope); err != nil || ok != want {
			t.Errorf("请求 %q: (%v, %v), 期望已同意过 = %v", scope, ok, err, want)
		}
	}
	if err := f.store.Insert(t.Context(), &Record{UserID: "42", ClientID: "tp", Resource: testResource}); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.gate.Granted(t.Context(), "42", "tp", testResource, ""); err != nil || !ok {
		t.Errorf("对不分范围的同意过之后还问: (%v, %v)", ok, err)
	}
}
