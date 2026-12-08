package oidcrp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// newTestClient 接上 fakeIssuer 的 Client。不给 OnAuthenticated: Client 不用它。
func newTestClient(t *testing.T, fi *fakeIssuer) *Client {
	t.Helper()
	c, err := NewClient(t.Context(), Config{
		IssuerURL:    fi.srv.URL,
		ClientID:     fakeClientID,
		ClientSecret: "client-secret-not-real",
		RedirectURL:  "https://rp.example.test/cb",
		CookieSecret: "cookie-secret-not-a-real-key",
	})
	if err != nil {
		t.Fatalf("构造 Client 失败: %v", err)
	}
	return c
}

// beginClient 走一遍 Begin, 返回授权页地址的查询参数与带着状态 cookie 的回调请求构造器。
func beginClient(t *testing.T, c *Client, fi *fakeIssuer, next string, opts AuthOptions) (url.Values, func(query url.Values) *http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	authURL, err := c.Begin(w, next, opts)
	if err != nil {
		t.Fatalf("Begin 失败: %v", err)
	}
	loc, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("授权页地址无法解析: %v", err)
	}
	q := loc.Query()
	fi.mu.Lock()
	fi.nonce = q.Get("nonce")
	fi.mu.Unlock()
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Begin 写了 %d 个 cookie, 期望 1 个", len(cookies))
	}
	return q, func(query url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/cb?"+query.Encode(), nil)
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		return r
	}
}

// TestClient_Begin_授权参数 prompt 按调用方给的发, 没给就不发; state、nonce、PKCE 一样不少。
func TestClient_Begin_授权参数(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi)

	for _, prompt := range []string{"select_account", "login", "login consent"} {
		q, _ := beginClient(t, c, fi, "/app", AuthOptions{Prompt: prompt})
		if q.Get("prompt") != prompt {
			t.Errorf("prompt = %q, 期望 %q", q.Get("prompt"), prompt)
		}
		for _, name := range []string{"state", "nonce", "code_challenge"} {
			if q.Get(name) == "" {
				t.Errorf("prompt=%q 时缺 %s", prompt, name)
			}
		}
		if q.Get("code_challenge_method") != "S256" {
			t.Errorf("code_challenge_method = %q", q.Get("code_challenge_method"))
		}
	}
	// 没给 prompt: 不发这个参数 (不发空值)
	q, _ := beginClient(t, c, fi, "/app", AuthOptions{})
	if q.Has("prompt") {
		t.Errorf("没给 prompt 却发了: %q", q.Get("prompt"))
	}
}

// TestFlowStart_不带prompt Flow.Start 的授权页地址与加 Client 之前一样: 不带 prompt。
func TestFlowStart_不带prompt(t *testing.T) {
	fi := newFakeIssuer(t)
	f, _ := newTestFlow(t, fi, "/unused")
	w := httptest.NewRecorder()
	f.Start(w, httptest.NewRequest(http.MethodGet, "/start?next=%2Fapp", nil))
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Query().Has("prompt") {
		t.Errorf("Start 发了 prompt: %s", loc)
	}
}

// TestClient_Complete 成功时交回身份与回跳目标; 失败时给出原因码与 (拿得到的) 回跳目标。
func TestClient_Complete(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi)

	t.Run("成功", func(t *testing.T) {
		q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
		w := httptest.NewRecorder()
		res, err := c.Complete(w, callback(url.Values{"state": {q.Get("state")}, "code": {"c"}}))
		if err != nil {
			t.Fatalf("Complete 失败: %v", err)
		}
		if res.Identity.Subject != "subject-1" || res.Next != "/app/home" {
			t.Errorf("结果 = %+v", res)
		}
		if w.Body.Len() != 0 || w.Code != http.StatusOK {
			t.Errorf("Complete 写了响应: %d %q", w.Code, w.Body.String())
		}
		if !clearsCookie(w) {
			t.Error("成功后没有清除状态 cookie")
		}
	})

	t.Run("用户取消: 不消费状态", func(t *testing.T) {
		q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
		w := httptest.NewRecorder()
		_, err := c.Complete(w, callback(url.Values{"state": {q.Get("state")}, "error": {"access_denied"}}))
		var ce *CallbackError
		if !errors.As(err, &ce) || ce.Reason != ReasonCancelled || ce.Next != "/app/home" {
			t.Fatalf("err = %v", err)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Error("取消时动了状态 cookie (应当留着自然过期)")
		}
		// 状态还在: 用户在上游退回去继续, 同一个 state 照样能完成
		if _, err := c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {q.Get("state")}, "code": {"c"}})); err != nil {
			t.Errorf("取消之后同一个流程没能继续: %v", err)
		}
	})

	t.Run("不合 SafeNext 的 next 按空处理", func(t *testing.T) {
		q, callback := beginClient(t, c, fi, "https://evil.example.test/", AuthOptions{})
		res, err := c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {q.Get("state")}, "code": {"c"}}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Next != "" {
			t.Errorf("外部地址被当作回跳目标保管了: %q", res.Next)
		}
	})

	t.Run("state 对不上", func(t *testing.T) {
		_, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
		_, err := c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {"other"}, "code": {"c"}}))
		var ce *CallbackError
		if !errors.As(err, &ce) || ce.Reason != ReasonState || ce.Next != "" {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("缺 code", func(t *testing.T) {
		q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
		_, err := c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {q.Get("state")}}))
		var ce *CallbackError
		if !errors.As(err, &ce) || ce.Reason != ReasonUpstream || ce.Next != "/app/home" {
			t.Fatalf("err = %v", err)
		}
	})
}

// clearsCookie 响应里有一条让浏览器删掉 cookie 的指令。
func clearsCookie(w *httptest.ResponseRecorder) bool {
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			return true
		}
	}
	return false
}
