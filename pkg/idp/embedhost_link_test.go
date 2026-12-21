package idp_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 内置宿主这一侧: 应用的会话就是 SessionUser, 绑定与上游再认证由已登录、带 CSRF 令牌的 POST 发起。

func (h *embeddedHost) sessionUser(r *http.Request) (account.UserID, bool) {
	if sess := h.session(r); sess != nil {
		return sess.userID, true
	}
	return "", false
}

func (h *embeddedHost) afterLink(w http.ResponseWriter, r *http.Request, res idp.LinkResult) {
	h.mu.Lock()
	h.links = append(h.links, res)
	h.mu.Unlock()
	http.Redirect(w, r, "/app/linked", http.StatusFound)
}

func (h *embeddedHost) afterReauth(w http.ResponseWriter, r *http.Request, res idp.ReauthResult) {
	h.mu.Lock()
	h.reauths = append(h.reauths, res)
	h.mu.Unlock()
	http.Redirect(w, r, "/app/reauthed", http.StatusFound)
}

// beginIntent 应用的「绑定」与「用上游再确认一次」按钮 (POST, 要会话与 CSRF 令牌)。
func (h *embeddedHost) beginIntent(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil || r.PostFormValue("csrf") != sess.csrf {
		http.Error(w, "app: forbidden", http.StatusForbidden)
		return
	}
	who := idp.Authenticated{UserID: sess.userID, At: sess.at}
	begin := h.engine.BeginLink
	if r.URL.Path == "/app/reauth" {
		begin = h.engine.BeginReauth
	}
	target, err := begin(w, r, r.PostFormValue("provider"), who, "/app/apps")
	if err != nil {
		http.Error(w, "app: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// jarBrowser 能直接看、改 cookie 的浏览器 (伪造请求的用例要动它)。
type jarBrowser struct {
	jar    *cookiejar.Jar
	client *http.Client
	t      *testing.T
}

func newJarBrowser(t *testing.T) *jarBrowser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &jarBrowser{jar: jar, t: t, client: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *jarBrowser) do(req *http.Request) *http.Response {
	b.t.Helper()
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp
}

func (b *jarBrowser) get(raw string) *http.Response {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.do(req)
}

func (b *jarBrowser) post(raw string, form url.Values) *http.Response {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

func location(t *testing.T, resp *http.Response) *url.URL {
	t.Helper()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("期望跳转, 得到 %d", resp.StatusCode)
	}
	return loc
}

// signInAs 在 b 里经上游登录成 user (应用建会话)。
func (h *embeddedHost) signInAs(t *testing.T, b *jarBrowser, user conformance.TestUser) {
	t.Helper()
	start := location(t, b.get(h.issuer+"/app/login?return=/app/apps"))
	authURL := location(t, b.get(h.issuer+start.RequestURI()))
	if resp := h.finishUpstream(t, b, authURL.String(), user, nil); location(t, resp).Path != "/app/apps" {
		t.Fatalf("登录之后到了 %s", location(t, resp))
	}
}

// finishUpstream 在上游以 user 身份同意, 回到库的回调 (mutate 可以先改回调地址)。
func (h *embeddedHost) finishUpstream(t *testing.T, b *jarBrowser, authURL string, user conformance.TestUser, mutate func(*url.URL)) *http.Response {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	h.upstream.Approve(u.Query().Get("state"), user)
	back := location(t, b.get(authURL))
	if mutate != nil {
		mutate(back)
	}
	return b.get(back.String())
}

// sessionOf b 当前的应用会话。
func (h *embeddedHost) sessionOf(t *testing.T, b *jarBrowser) (string, *appSession) {
	t.Helper()
	for _, c := range b.jar.Cookies(mustURL(t, h.issuer+"/")) {
		if c.Name == sessionCookie {
			h.mu.Lock()
			defer h.mu.Unlock()
			return c.Value, h.sessions[c.Value]
		}
	}
	t.Fatal("浏览器里没有应用的会话")
	return "", nil
}

// startIntent 已登录的 b 点「绑定」/「再确认」, 返回上游授权页的地址。
func (h *embeddedHost) startIntent(t *testing.T, b *jarBrowser, path string) string {
	t.Helper()
	_, sess := h.sessionOf(t, b)
	resp := b.post(h.issuer+path, url.Values{"csrf": {sess.csrf}, "provider": {embedUpstream}})
	loc := location(t, resp)
	if !strings.HasPrefix(loc.String(), h.upstream.URL+"/") {
		t.Fatalf("%s 跳到了 %s", path, loc)
	}
	return loc.String()
}

func (h *embeddedHost) lastFailure(t *testing.T) federation.UpstreamFailure {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.failures) == 0 {
		t.Fatal("应用没有收到失败")
	}
	return h.failures[len(h.failures)-1]
}

func (h *embeddedHost) ownerOf(t *testing.T, subject string) account.UserID {
	t.Helper()
	fi, err := h.accounts.GetIdentity(t.Context(), h.identityKey, subject)
	if err != nil {
		t.Fatal(err)
	}
	if fi == nil {
		return ""
	}
	return fi.UserID
}

func testUser(label string) conformance.TestUser {
	key := label + "-" + rand.Text()
	return conformance.TestUser{Key: key, Email: key + "@example.test", Name: "User " + label, Picture: "https://img.example.test/" + key + ".png"}
}

func TestEmbedded_绑定与上游再认证(t *testing.T) {
	h := startEmbeddedHost(t)
	alice, bob := testUser("alice"), testUser("bob")
	ba, bb := newJarBrowser(t), newJarBrowser(t)
	h.signInAs(t, ba, alice)
	h.signInAs(t, bb, bob)
	aliceID, bobID := h.ownerOf(t, alice.Key), h.ownerOf(t, bob.Key)

	t.Run("绑定: 绑上之后归这个账号; 不调 AfterUpstream、不建号、不改资料; 再绑一次算成功", func(t *testing.T) {
		extra := testUser("alice-extra")
		signIns := h.signIns
		resp := h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/link"), extra, nil)
		if loc := location(t, resp); loc.Path != "/app/linked" {
			t.Fatalf("绑定之后到了 %s", loc)
		}
		if got := h.ownerOf(t, extra.Key); got != aliceID {
			t.Fatalf("上游身份归 %q, 期望 alice", got)
		}
		h.mu.Lock()
		res, calls := h.links[len(h.links)-1], h.signIns
		h.mu.Unlock()
		if res.UserID != aliceID || !res.Added || res.Identity.Subject != extra.Key || res.Upstream != embedUpstream || res.Next != "/app/apps" {
			t.Errorf("AfterLink 拿到 %+v", res)
		}
		if calls != signIns {
			t.Errorf("绑定往返调了 AfterUpstream (%d → %d 次)", signIns, calls)
		}
		if u, _ := h.accounts.GetUserByID(t.Context(), aliceID); u.Email != alice.Email || u.Name != alice.Name {
			t.Errorf("绑定改了资料: %s / %s", u.Email, u.Name)
		}
		if !h.hasEvent(audit.IdentityLinked, aliceID) {
			t.Error("没有 identity.linked 事件")
		}
		// 已属本账号: 成功, 什么都不写
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/link"), extra, nil)
		h.mu.Lock()
		again := h.links[len(h.links)-1]
		h.mu.Unlock()
		if again.Added || again.UserID != aliceID {
			t.Errorf("再绑一次: %+v, 期望成功且 Added 为 false", again)
		}
	})

	t.Run("绑定: 已属别的账号 → identity_taken, 不合并", func(t *testing.T) {
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/link"), bob, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonIdentityTaken || f.Intent != federation.IntentLink {
			t.Errorf("失败 %+v, 期望 identity_taken / link", f)
		}
		if got := h.ownerOf(t, bob.Key); got != bobID {
			t.Errorf("bob 的上游身份变成了 %q 的", got)
		}
	})

	t.Run("绑定的跨站请求伪造: 回来时没有应用会话 → 拒绝", func(t *testing.T) {
		b := newJarBrowser(t)
		h.signInAs(t, b, alice)
		authURL := h.startIntent(t, b, "/app/link")
		b.jar.SetCookies(mustURL(t, h.issuer+"/"), []*http.Cookie{{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1}})
		victim := testUser("no-session")
		h.finishUpstream(t, b, authURL, victim, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonSessionMismatch {
			t.Errorf("失败 %+v, 期望 session_mismatch", f)
		}
		if got := h.ownerOf(t, victim.Key); got != "" {
			t.Errorf("没有会话却绑上了 (或建了号): %q", got)
		}
	})

	t.Run("绑定的跨站请求伪造: 回来时登录的不是发起的那个人 (目标用户的签名对不上) → 拒绝", func(t *testing.T) {
		b := newJarBrowser(t)
		h.signInAs(t, b, alice)
		authURL := h.startIntent(t, b, "/app/link")
		bobSession, _ := h.sessionOf(t, bb)
		b.jar.SetCookies(mustURL(t, h.issuer+"/"), []*http.Cookie{{Name: sessionCookie, Value: bobSession, Path: "/"}})
		victim := testUser("other-user")
		h.finishUpstream(t, b, authURL, victim, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonSessionMismatch || f.Intent != "" {
			t.Errorf("失败 %+v, 期望 session_mismatch (意图认不出)", f)
		}
		if got := h.ownerOf(t, victim.Key); got != "" {
			t.Errorf("绑到了 %q", got)
		}
	})

	t.Run("绑定的跨站请求伪造: 回调的 state 与 cookie 对不上 → 拒绝", func(t *testing.T) {
		victim := testUser("state")
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/link"), victim, func(u *url.URL) {
			q := u.Query()
			q.Set("state", flipFirst(q.Get("state")))
			u.RawQuery = q.Encode()
		})
		if f := h.lastFailure(t); f.Reason != federation.ReasonState {
			t.Errorf("失败 %+v, 期望 state", f)
		}
		if got := h.ownerOf(t, victim.Key); got != "" {
			t.Errorf("绑到了 %q", got)
		}
	})

	t.Run("绑定的跨站请求伪造: 意图被换 (再认证改成绑定) → 拒绝; 不改就照常再认证", func(t *testing.T) {
		victim := testUser("swapped")
		authURL := h.startIntent(t, ba, "/app/reauth")
		h.swapIntent(t, ba, authURL, federation.IntentReauth, federation.IntentLink)
		h.finishUpstream(t, ba, authURL, victim, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonSessionMismatch {
			t.Errorf("失败 %+v, 期望 session_mismatch", f)
		}
		if got := h.ownerOf(t, victim.Key); got != "" {
			t.Errorf("换了意图之后绑上了: %q", got)
		}
		// 阳性对照: 同样的往返不改意图, 用自己的上游身份再认证成功
		n := len(h.reauths)
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/reauth"), alice, nil)
		if len(h.reauths) != n+1 {
			t.Fatal("不改意图的再认证没有成功 (对照失效)")
		}
	})

	t.Run("上游再认证: 自己的上游身份 → AfterReauth; 陌生的、属于别的已有账号的 → wrong_identity, 不建号、会话不变", func(t *testing.T) {
		before := time.Now().Add(-time.Second)
		resp := h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/reauth"), alice, nil)
		if loc := location(t, resp); loc.Path != "/app/reauthed" {
			t.Fatalf("再认证之后到了 %s", loc)
		}
		h.mu.Lock()
		res := h.reauths[len(h.reauths)-1]
		h.mu.Unlock()
		if res.UserID != aliceID || res.Identity.Subject != alice.Key || res.At.Before(before) {
			t.Errorf("AfterReauth 拿到 %+v", res)
		}
		stranger := testUser("stranger")
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/reauth"), stranger, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonWrongIdentity || f.Intent != federation.IntentReauth {
			t.Errorf("失败 %+v, 期望 wrong_identity / reauth", f)
		}
		if got := h.ownerOf(t, stranger.Key); got != "" {
			t.Errorf("再认证给陌生的上游身份建了号: %q", got)
		}
		// alice 发起再认证, 在上游选了 bob 的账号 (bob 的上游身份绑在 bob 的已有账号上)
		h.mu.Lock()
		n := len(h.reauths)
		h.mu.Unlock()
		h.finishUpstream(t, ba, h.startIntent(t, ba, "/app/reauth"), bob, nil)
		h.mu.Lock()
		got := len(h.reauths)
		h.mu.Unlock()
		if got != n {
			t.Errorf("别的账号的上游身份通过了 alice 的再认证 (AfterReauth %d → %d 次)", n, got)
		}
		if f := h.lastFailure(t); f.Reason != federation.ReasonWrongIdentity || f.Intent != federation.IntentReauth {
			t.Errorf("失败 %+v, 期望 wrong_identity / reauth", f)
		}
		if _, sess := h.sessionOf(t, ba); sess == nil || sess.userID != aliceID {
			t.Errorf("alice 的会话变了: %+v", sess)
		}
		if got := h.ownerOf(t, bob.Key); got != bobID {
			t.Errorf("bob 的上游身份归 %q, 期望 bob", got)
		}
	})

	t.Run("发起: 不够近的认证、停用的账号、没有这个上游、没登录", func(t *testing.T) {
		w := discardWriter{}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.issuer+"/app/link", nil)
		if err != nil {
			t.Fatal(err)
		}
		stale := idp.Authenticated{UserID: aliceID, At: time.Now().Add(-idp.DefaultReauthWindow - time.Minute)}
		if _, err := h.engine.BeginLink(w, r, embedUpstream, stale, ""); !errors.Is(err, idp.ErrReauthenticate) {
			t.Errorf("11 分钟前的认证: %v, 期望 ErrReauthenticate", err)
		}
		// 再认证本身不要求近期认证
		if _, err := h.engine.BeginReauth(w, r, embedUpstream, stale, ""); err != nil {
			t.Errorf("再认证: %v", err)
		}
		if _, err := h.engine.BeginLink(w, r, "nope", idp.Authenticated{UserID: aliceID, At: time.Now()}, ""); !errors.Is(err, idp.ErrUnknownUpstream) {
			t.Errorf("没有这个上游: %v", err)
		}
		if _, err := h.engine.BeginLink(w, r, embedUpstream, idp.Authenticated{At: time.Now()}, ""); err == nil {
			t.Error("没有用户编号也发起了")
		}
		disabled := testUser("disabled")
		b := newJarBrowser(t)
		h.signInAs(t, b, disabled)
		id := h.ownerOf(t, disabled.Key)
		if err := h.accounts.SetEnabled(id, false); err != nil {
			t.Fatal(err)
		}
		if _, err := h.engine.BeginLink(w, r, embedUpstream, idp.Authenticated{UserID: id, At: time.Now()}, ""); !errors.Is(err, idp.ErrAccountDisabled) {
			t.Errorf("停用的账号: %v, 期望 ErrAccountDisabled", err)
		}
	})
}

// swapIntent 把 b 里 authURL 那次往返的意图 cookie 的内容从 from 改成 to (签名不动)。
func (h *embeddedHost) swapIntent(t *testing.T, b *jarBrowser, authURL, from, to string) {
	t.Helper()
	cb := mustURL(t, h.issuer+embedMount+"/federation/"+embedUpstream+"/callback")
	name := embedCookiePrefix + "i_" + mustURL(t, authURL).Query().Get("state")[:16]
	for _, c := range b.jar.Cookies(cb) {
		if c.Name != name {
			continue
		}
		payload, sig, _ := strings.Cut(c.Value, ".")
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil || body["k"] != from {
			t.Fatalf("意图 cookie 的内容: %s", raw)
		}
		body["k"] = to
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
		b.jar.SetCookies(cb, []*http.Cookie{{Name: c.Name, Value: base64.RawURLEncoding.EncodeToString(raw) + "." + sig,
			Path: embedMount + "/federation/"}})
		return
	}
	t.Fatal("没有意图 cookie")
}

func (h *embeddedHost) hasEvent(kind audit.Kind, userID account.UserID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.events {
		if e.Kind == kind && e.UserID == userID {
			return true
		}
	}
	return false
}

// discardWriter 只收 cookie 的响应 (直接调入口的用例不看响应)。
type discardWriter struct{}

func (discardWriter) Header() http.Header         { return http.Header{} }
func (discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (discardWriter) WriteHeader(int)             {}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// AfterUpstreamSignIn (与 AfterUpstream 二选一): 上游登录成功之后收到账号、上游名、上游身份 (Provider 是身份键) 与 next。
func TestEmbedded_上游登录的结果交给AfterUpstreamSignIn(t *testing.T) {
	var got []federation.UpstreamSignIn
	h := startEmbeddedHost(t, func(h *embeddedHost, c *idp.Config) {
		c.SignIn.AfterUpstream = nil
		c.SignIn.AfterUpstreamSignIn = func(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
			h.mu.Lock()
			got = append(got, s)
			h.mu.Unlock()
			h.afterUpstream(w, r, s.User, s.Next)
		}
	})
	alice := testUser("alice")
	resp := h.signInVia(t, conformance.NewBrowser(t, h.target.HTTP.Transport), "/app/apps?from=login", alice)
	if loc := location(t, resp); loc.RequestURI() != "/app/apps?from=login" {
		t.Errorf("登录之后到了 %s", loc)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("AfterUpstreamSignIn 调了 %d 次", len(got))
	}
	s := got[0]
	if s.User == nil || s.User.ID == "" || s.Upstream != embedUpstream || s.Identity.Provider != h.identityKey ||
		s.Identity.Subject != alice.Key || s.Next != "/app/apps?from=login" {
		t.Errorf("AfterUpstreamSignIn 拿到 %+v", s)
	}
	if fi, err := h.accounts.GetIdentity(t.Context(), h.identityKey, alice.Key); err != nil || fi == nil || fi.UserID != s.User.ID {
		t.Errorf("上游身份归 %+v (%v), 期望交出来的账号", fi, err)
	}
}
