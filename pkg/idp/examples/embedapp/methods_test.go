package embedapp_test

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// checkLinkUnlinkDelete 经上游登录的成员在「登录方式」页上: 再绑一个上游身份 → 解绑 → 最后一种不能去掉 → 注销 (成员、
// 上游身份关联、协议状态都清掉, 稳定键进墓碑, 会话结束)。
func (h *host) checkLinkUnlinkDelete(t *testing.T) {
	ctx := t.Context()
	b := h.browser(t)
	key := "member-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "Member"}
	if loc := conformance.MustLocation(t, h.signInVia(t, b, "/login?return=/account/methods", member)); loc.Path != "/account/methods" {
		t.Fatalf("登录之后到了 %s", loc)
	}
	id := h.memberOf(t, member).ID
	page := conformance.Body(t, b.Get(t, h.issuer+"/account/methods"))
	csrf := formFields(page).Get("csrf")
	if csrf == "" || !strings.Contains(page, member.Key) {
		t.Fatalf("登录方式页: %s", page)
	}

	// 再绑一个上游身份: 由已登录、带 CSRF 令牌的 POST 发起
	second := conformance.TestUser{Key: "linked-" + rand.Text(), Email: "linked@example.test", Name: "Linked"}
	toUpstream := conformance.MustLocation(t, b.PostForm(t, h.issuer+"/account/link", url.Values{"csrf": {csrf}}))
	h.upstream.Approve(toUpstream.Query().Get("state"), second)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	done := conformance.MustLocation(t, b.Get(t, back.String()))
	if done.Path != "/account/methods" || done.Query().Get("linked") != "1" {
		t.Fatalf("绑定之后到了 %s", done)
	}
	if page := conformance.Body(t, b.Get(t, done.String())); !strings.Contains(page, "已绑定到账号 "+member.Email) {
		t.Errorf("绑定成功的页面没写明绑到了哪个账号: %s", page)
	}
	if fi, err := h.app.Members().GetIdentity(ctx, h.upstream.URL, second.Key); err != nil || fi == nil || fi.UserID != id {
		t.Fatalf("绑定之后上游身份归 %+v (%v)", fi, err)
	}
	if u, _ := h.app.Members().GetUserByID(ctx, id); u.Email != member.Email {
		t.Errorf("绑定改了邮箱: %q", u.Email)
	}
	// 没有 CSRF 令牌的提交被拒
	if resp := b.PostForm(t, h.issuer+"/account/link", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("没有 CSRF 令牌的绑定: %d", resp.StatusCode)
	}

	unlink := func(subject string) *http.Response {
		return b.PostForm(t, h.issuer+"/account/unlink", url.Values{"csrf": {csrf}, "provider": {h.upstream.URL}, "subject": {subject}})
	}
	// 解绑 (还有原来那个上游身份, 可以去掉)
	if resp := unlink(second.Key); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("解绑: %d %s", resp.StatusCode, conformance.Body(t, resp))
	}
	if fi, _ := h.app.Members().GetIdentity(ctx, h.upstream.URL, second.Key); fi != nil {
		t.Error("解绑之后上游身份还在")
	}
	// 再解绑一次 (已经没有了): 明说没有这个登录方式, 不当成功
	if resp := unlink(second.Key); resp.StatusCode != http.StatusNotFound {
		t.Errorf("再解绑一次: %d, 期望 404", resp.StatusCode)
	}
	// 最后一种: 不能去掉, 什么都不动
	if resp := unlink(member.Key); resp.StatusCode != http.StatusConflict {
		t.Errorf("解绑最后一种: %d, 期望 409", resp.StatusCode)
	}
	if fi, _ := h.app.Members().GetIdentity(ctx, h.upstream.URL, member.Key); fi == nil || fi.UserID != id {
		t.Fatalf("解绑最后一种被拒之后, 上游身份归 %+v", fi)
	}

	// 注销: 成员、上游身份关联、协议状态都清掉; 稳定键进墓碑; 会话结束
	u, _ := h.app.Members().GetUserByID(ctx, id)
	if resp := b.PostForm(t, h.issuer+"/account/delete", url.Values{"csrf": {csrf}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("注销: %d %s", resp.StatusCode, conformance.Body(t, resp))
	}
	if got, _ := h.app.Members().GetUserByID(ctx, id); got != nil {
		t.Error("注销之后成员还在")
	}
	for table, want := range map[string]int{
		"member_logins WHERE member_id = ?":              0,
		"idp_stable_key_tombstones WHERE key_digest = ?": 1,
		"idp_pairwise_subs WHERE user_id = ?":            0,
		"idp_consents WHERE user_id = ?":                 0,
	} {
		arg := any(string(id))
		if strings.HasPrefix(table, "idp_stable_key_tombstones") {
			arg = account.StableKeyDigest(u.InternalID)
		}
		var n int
		if err := h.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table, arg).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d 行 (%v), 期望 %d", table, n, err, want)
		}
	}
	if loc := conformance.MustLocation(t, b.Get(t, h.issuer+"/account/methods")); loc.Path != "/login" {
		t.Errorf("注销之后会话还在: 到了 %s", loc)
	}
}
