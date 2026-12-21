package idp_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// 带意图的往返 (绑定、上游再认证) 的「这一趟带意图」签在 rp 的状态里: 意图 cookie 丢了或多出来都按 session_mismatch 拒绝,
// 不退化成普通的上游登录; 标记不交给应用, 也不能从登录入口带进来。
func TestEmbedded_带意图的往返状态不全时拒绝(t *testing.T) {
	h := startEmbeddedHost(t)
	alice := testUser("alice")
	ba := newJarBrowser(t)
	h.signInAs(t, ba, alice)
	aliceID := h.ownerOf(t, alice.Key)
	callback := mustURL(t, h.issuer+embedMount+"/federation/"+embedUpstream+"/callback")
	intentCookie := func(authURL string) string {
		return embedCookiePrefix + "i_" + mustURL(t, authURL).Query().Get("state")[:16]
	}
	signIns := func() int {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.signIns
	}

	t.Run("意图 cookie 丢了: session_mismatch, 不建号、不登录、会话不变", func(t *testing.T) {
		extra := testUser("extra")
		authURL := h.startIntent(t, ba, "/app/link")
		name, dropped := intentCookie(authURL), false
		for _, c := range ba.jar.Cookies(callback) {
			if c.Name == name {
				ba.jar.SetCookies(callback, []*http.Cookie{{Name: c.Name, Value: "", Path: embedMount + "/federation/", MaxAge: -1}})
				dropped = true
			}
		}
		if !dropped {
			t.Fatal("没有意图 cookie (对照失效)")
		}
		before := signIns()
		h.finishUpstream(t, ba, authURL, extra, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonSessionMismatch {
			t.Errorf("失败 %+v, 期望 session_mismatch", f)
		}
		if got := h.ownerOf(t, extra.Key); got != "" {
			t.Errorf("给回来的上游身份建了号或绑上了: %q", got)
		}
		if signIns() != before {
			t.Error("按普通的上游登录建了会话")
		}
		if _, sess := h.sessionOf(t, ba); sess == nil || sess.userID != aliceID {
			t.Errorf("alice 的会话变了: %+v", sess)
		}
	})

	t.Run("普通的上游登录多出一个意图 cookie: session_mismatch, 不登录", func(t *testing.T) {
		bob := testUser("bob")
		b := newJarBrowser(t)
		start := location(t, b.get(h.issuer+"/app/login?return=/app/apps"))
		authURL := location(t, b.get(h.issuer+start.RequestURI())).String()
		b.jar.SetCookies(callback, []*http.Cookie{{Name: intentCookie(authURL), Value: "e30.AAAA", Path: embedMount + "/federation/"}})
		before := signIns()
		h.finishUpstream(t, b, authURL, bob, nil)
		if f := h.lastFailure(t); f.Reason != federation.ReasonSessionMismatch {
			t.Errorf("失败 %+v, 期望 session_mismatch", f)
		}
		if got := h.ownerOf(t, bob.Key); got != "" || signIns() != before {
			t.Errorf("照普通的上游登录建了号 (%q) 或会话", got)
		}
	})

	t.Run("上游报错: 交给应用的 next 不带标记, 认得出意图", func(t *testing.T) {
		authURL := h.startIntent(t, ba, "/app/link")
		h.finishUpstream(t, ba, authURL, testUser("cancel"), func(u *url.URL) {
			u.RawQuery = url.Values{"error": {"access_denied"}, "state": {mustURL(t, authURL).Query().Get("state")}}.Encode()
		})
		if f := h.lastFailure(t); f.Reason != federation.ReasonCancelled || f.Intent != federation.IntentLink || f.Next != "/app/apps" {
			t.Errorf("失败 %+v, 期望 cancelled / link / next = /app/apps", f)
		}
	})

}

// 登录入口不放行带意图标记的 next (应用的回跳判据写得宽、放行了它也一样): 照常是普通的上游登录, 不被当成意图不全的往返拒绝。
func TestEmbedded_登录入口不放行带意图标记的next(t *testing.T) {
	h := startEmbeddedHost(t, func(_ *embeddedHost, c *idp.Config) {
		c.SignIn.SafeNext = func(next string) bool { return rp.DefaultSafeNext(next) || strings.HasPrefix(next, "\x00") }
	})
	carol := testUser("carol")
	b := newJarBrowser(t)
	marked := "\x00intent:" + federation.IntentLink + "\x00/app/apps"
	start := h.issuer + embedMount + "/federation/" + embedUpstream + "/start?" + url.Values{"next": {marked}}.Encode()
	authURL := location(t, b.get(start)).String()
	resp := h.finishUpstream(t, b, authURL, carol, nil)
	if got := h.ownerOf(t, carol.Key); got == "" {
		t.Errorf("没有照普通的上游登录建号: 到了 %s", location(t, resp))
	}
}
