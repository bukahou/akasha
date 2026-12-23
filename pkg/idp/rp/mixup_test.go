package rp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newNamedClient 与 newTestClient 相同的密钥与 cookie 名, 只有上游不同 (一个应用配了几个上游时就是这样)。
func newNamedClient(t *testing.T, fi *fakeIssuer, upstream string) *Client {
	t.Helper()
	c, err := NewClient(t.Context(), Config{
		IssuerURL: fi.srv.URL, Upstream: upstream, ClientID: fakeClientID, ClientSecret: "client-secret-not-real",
		RedirectURL: "https://rp.example/cb", CookieSecret: "cookie-secret-not-a-real-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantReason(t *testing.T, what string, err error, reason, next string) {
	t.Helper()
	var ce *CallbackError
	if !errors.As(err, &ce) || ce.Reason != reason || ce.Next != next {
		t.Errorf("%s: %v (%+v), 期望 %s、next %q", what, err, ce, reason, next)
	}
}

func (fi *fakeIssuer) exchanges() int {
	fi.mu.Lock()
	defer fi.mu.Unlock()
	return fi.tokenHits
}

// 从一个上游出发、回到另一个上游的回调: 不认, 也不拿授权码去兑换。没给名字的按 issuer 分。
func TestComplete_状态只认出发时的上游(t *testing.T) {
	for _, names := range [][2]string{{"one", "two"}, {"", ""}} {
		one, two := newFakeIssuer(t), newFakeIssuer(t)
		from, back := newNamedClient(t, one, names[0]), newNamedClient(t, two, names[1])
		q, callback := beginClient(t, from, two, "/app/home", AuthOptions{}) // two 签的 id_token 带着这次的 nonce
		w := httptest.NewRecorder()
		_, err := back.Complete(w, callback(url.Values{"state": {q.Get("state")}, "code": {"c"}}))
		wantReason(t, "回到另一个上游", err, ReasonState, "")
		if two.exchanges() != 0 || !clearsCookie(w) {
			t.Errorf("授权码兑换了 %d 次, 清掉状态 cookie: %v", two.exchanges(), clearsCookie(w))
		}
	}
}

// 不带上游名的状态 (旧版本写的 cookie, 登录走到一半时换了版本) 照旧认。
func TestComplete_没记上游的状态照旧认(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
	r := callback(url.Values{"state": {q.Get("state")}, "code": {"c"}})
	ck := r.Cookies()[0]
	payload, err := c.keeper.verify(ck.Value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["u"] != "one" {
		t.Fatalf("状态里没有记下上游: %v", fields)
	}
	delete(fields, "u")
	old, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Cookie", ck.Name+"="+c.keeper.sign(old))
	if res, err := c.Complete(httptest.NewRecorder(), r); err != nil || res.Next != "/app/home" {
		t.Errorf("(%+v, %v), 期望照常登录", res, err)
	}
}

// 回调带了 iss: 必须逐字节等于上游的 issuer; 没带的照常。报错的回调同样核对。
func TestComplete_回调的iss必须是这个上游(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	for name, tc := range map[string]struct {
		iss    []string
		reason string
	}{
		"没带":     {nil, ""},
		"相同":     {[]string{fi.srv.URL}, ""},
		"别的上游":   {[]string{"https://evil.example.test"}, ReasonState},
		"多一个斜杠":  {[]string{fi.srv.URL + "/"}, ReasonState},
		"空的":     {[]string{""}, ReasonState},
		"只差大小写":  {[]string{strings.ToUpper(fi.srv.URL)}, ReasonState},
		"两个不一样的": {[]string{fi.srv.URL, "https://evil.example.test"}, ReasonState},
	} {
		t.Run(name, func(t *testing.T) {
			q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
			before := fi.exchanges()
			query := url.Values{"state": {q.Get("state")}, "code": {"c"}}
			if tc.iss != nil {
				query["iss"] = tc.iss
			}
			_, err := c.Complete(httptest.NewRecorder(), callback(query))
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("照常登录失败: %v", err)
				}
				return
			}
			wantReason(t, "iss 对不上", err, tc.reason, "/app/home")
			if fi.exchanges() != before {
				t.Error("iss 对不上还拿授权码去兑换了")
			}
		})
	}
	q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
	_, err := c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {q.Get("state")}, "error": {"access_denied"}, "iss": {"https://evil.example.test"}}))
	wantReason(t, "报错的回调, iss 对不上", err, ReasonState, "/app/home")
}

// 发现文档声明了授权响应会带 iss: 带 code 的回调里没有就不认, 也不兑换。报告错误的回调不要求
// (有的 provider 声明了, 报错时却不带), 照旧按报的错误处理。
func TestComplete_声明了会带iss却没带(t *testing.T) {
	fi := newFakeIssuer(t)
	fi.discovery = func(doc map[string]any) { doc["authorization_response_iss_parameter_supported"] = true }
	c := newNamedClient(t, fi, "one")
	for name, tc := range map[string]struct {
		query     url.Values
		reason    string
		exchanges int
	}{
		"带了":       {url.Values{"code": {"c"}, "iss": {fi.srv.URL}}, "", 1},
		"没带":       {url.Values{"code": {"c"}}, ReasonState, 0},
		"带的是别的":    {url.Values{"code": {"c"}, "iss": {"https://evil.example.test"}}, ReasonState, 0},
		"用户取消, 没带": {url.Values{"error": {"access_denied"}}, ReasonCancelled, 0},
		"上游报错, 没带": {url.Values{"error": {"server_error"}}, ReasonUpstream, 0},
	} {
		t.Run(name, func(t *testing.T) {
			q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
			before := fi.exchanges()
			tc.query.Set("state", q.Get("state"))
			res, err := c.Complete(httptest.NewRecorder(), callback(tc.query))
			switch {
			case tc.reason != "":
				wantReason(t, name, err, tc.reason, "/app/home")
			case err != nil || res.Next != "/app/home":
				t.Errorf("(%+v, %v), 期望照常登录", res, err)
			}
			if got := fi.exchanges() - before; got != tc.exchanges {
				t.Errorf("授权码兑换了 %d 次, 期望 %d", got, tc.exchanges)
			}
		})
	}
}

// 声明写成了别的类型 (字符串 "true"): 构造时就失败, 不当成没声明。
func TestNewClient_会带iss的声明写错类型(t *testing.T) {
	fi := newFakeIssuer(t)
	fi.discovery = func(doc map[string]any) { doc["authorization_response_iss_parameter_supported"] = "true" }
	if _, err := NewClient(t.Context(), Config{
		IssuerURL: fi.srv.URL, ClientID: fakeClientID, ClientSecret: "client-secret-not-real",
		RedirectURL: "https://rp.example/cb", CookieSecret: "cookie-secret-not-a-real-key",
	}); err == nil {
		t.Error("声明不是布尔值, 构造却成功了")
	}
}

// 往返 cookie (名字 + 值) 放不进浏览器的上限时丢掉 next, 登录照常; 放得进的不丢。
func TestBegin_过长的next被丢掉(t *testing.T) {
	const browserLimit = 4096
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	kept, dropped := 0, 0
	for _, n := range []int{10, 2000, 2600, 2700, 2710, 2720, 2730, 2740, 2750, 2760, 2770, 2780, 2790, 2800, 2900, 6000, 20000} {
		next := "/" + strings.Repeat("a", n-1)
		q, callback := beginClient(t, c, fi, next, AuthOptions{})
		r := callback(url.Values{"state": {q.Get("state")}, "code": {"c"}})
		ck := r.Cookies()[0]
		if size := len(ck.Name) + len(ck.Value); size > browserLimit {
			t.Errorf("next %d 字节: 往返 cookie %d 字节, 浏览器会丢掉它", n, size)
		}
		res, err := c.Complete(httptest.NewRecorder(), r)
		switch {
		case err != nil:
			t.Errorf("next %d 字节: 登录失败: %v", n, err)
		case res.Next == next:
			kept = n
		case res.Next == "":
			if dropped == 0 {
				dropped = n
			}
		default:
			t.Errorf("next %d 字节: 交回的是截断的 %d 字节", n, len(res.Next))
		}
	}
	if kept < 2700 || dropped < kept || dropped > 2900 {
		t.Errorf("最长留住 %d 字节、从 %d 字节起丢掉: 期望只丢放不下的", kept, dropped)
	}
}

// 带 error 的回调同样先核对状态: 别的网站让访客打开的回调不算「用户取消」。
func TestComplete_报错的回调先核对状态(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	_, err := c.Complete(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/cb?error=access_denied", nil))
	wantReason(t, "没有状态", err, ReasonState, "")
	_, err = c.Complete(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/cb?error=access_denied&state=made-up", nil))
	wantReason(t, "编造的 state", err, ReasonState, "")

	q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
	w := httptest.NewRecorder()
	_, err = c.Complete(w, callback(url.Values{"state": {q.Get("state")}, "error": {"access_denied"}}))
	wantReason(t, "用户取消", err, ReasonCancelled, "/app/home")
	if !clearsCookie(w) {
		t.Error("取消之后往返 cookie 没有清掉")
	}
}
