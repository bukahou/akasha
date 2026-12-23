package federation

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"
)

// 同一个 issuer 上登记的两个客户端是两个上游: 从一个出发, 回到另一个的回调不认 (状态里记的是上游的名字)。
func TestComplete_同一个issuer的两个上游也分开(t *testing.T) {
	up := newFakeUpstream(t)
	build := func(name string) *OIDCProvider {
		p, err := OIDCUpstream{Name: name, IssuerURL: up.srv.URL, ClientID: fakeUpstreamClientID, ClientSecret: "client-secret-not-real"}.Build(testHostSettings())
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Discover(t.Context()); err != nil {
			t.Fatal(err)
		}
		return p
	}
	web, app := build("corp-web"), build("corp-app")
	for _, back := range []*OIDCProvider{web, app} {
		w := httptest.NewRecorder()
		authURL, err := web.Begin(w, "")
		if err != nil {
			t.Fatal(err)
		}
		q := up.sawAuthURL(t, authURL)
		r := httptest.NewRequest("GET", "/federation/"+back.Name()+"/callback?"+url.Values{"code": {"c"}, "state": {q.Get("state")}}.Encode(), nil)
		for _, ck := range w.Result().Cookies() {
			r.AddCookie(ck)
		}
		_, _, err = back.Complete(httptest.NewRecorder(), r)
		var f *CallbackFailure
		if rejected := errors.As(err, &f) && f.Reason == ReasonState; rejected != (back == app) {
			t.Errorf("从 corp-web 出发、回到 %s: %v", back.Name(), err)
		}
	}
}
