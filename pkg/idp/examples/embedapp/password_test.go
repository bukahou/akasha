package embedapp_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// testPassword 测试成员的口令 (不在常用口令表里, 够长)。
const testPassword = "embedded app test passphrase"

// TestConformance_示例内置应用_口令登录 ⭐ 黑盒套件在「用口令登录」的宿主下再跑一遍: 测试用户是本地成员 (邮箱与口令,
// 经本地账号模块登录), 不经上游; id_token 带 amr = [pwd]。另有登录方式页上的绑定、解绑、注销的自查。
func TestConformance_示例内置应用_口令登录(t *testing.T) {
	h := startHost(t)
	h.password, h.byKey = true, map[string]account.UserID{}
	h.target.AMR = []string{"pwd"}
	conformance.Run(t, h.target)
	t.Run("内置_口令登录_绑定解绑注销", h.checkLinkUnlinkDelete)
}

// passwordSignInVia 应用的登录页上用邮箱与口令登录 (loginURI 带 return); 第一次见到这个测试用户时先建成员。
// 返回登录之后的响应 (回到 return 的跳转)。
func (h *host) passwordSignInVia(t *testing.T, b *conformance.Browser, loginURI string, user conformance.TestUser) *http.Response {
	t.Helper()
	h.ensurePasswordMember(t, user)
	u, err := url.Parse(loginURI)
	if err != nil {
		t.Fatal(err)
	}
	page := conformance.Body(t, b.Get(t, h.issuer+loginURI))
	if !strings.Contains(page, `name="password"`) {
		t.Fatalf("应用的登录页上没有口令框: %s", page)
	}
	return b.PostForm(t, h.issuer+"/login/password", url.Values{
		"email": {user.Email}, "password": {testPassword}, "return": {u.Query().Get("return")},
	})
}

// ensurePasswordMember 按测试用户的资料建一个本地成员 (邮箱已验证、有口令、头像)。
func (h *host) ensurePasswordMember(t *testing.T, user conformance.TestUser) account.UserID {
	t.Helper()
	if id, ok := h.byKey[user.Key]; ok {
		return id
	}
	ctx := context.Background()
	id, err := h.app.AddPasswordMember(ctx, user.Email, user.Name, testPassword)
	if err != nil {
		t.Fatalf("建本地成员: %v", err)
	}
	if user.Picture != "" {
		if err := h.app.Members().SetAvatar(ctx, id, user.Picture); err != nil {
			t.Fatal(err)
		}
	}
	h.byKey[user.Key] = id
	return id
}

// checkLinkUnlinkDelete 本地成员在「登录方式」页上: 绑定上游 → 解绑 → 注销 (成员、口令、协议状态都清掉, 稳定键进墓碑,
// 会话结束)。
func (h *host) checkLinkUnlinkDelete(t *testing.T) {
	ctx := t.Context()
	b := h.browser(t)
	key := "local-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "Local"}
	id := h.ensurePasswordMember(t, member)
	if loc := conformance.MustLocation(t, h.passwordSignInVia(t, b, "/login?return=/account/methods", member)); loc.Path != "/account/methods" {
		t.Fatalf("登录之后到了 %s", loc)
	}
	page := conformance.Body(t, b.Get(t, h.issuer+"/account/methods"))
	csrf := formFields(page).Get("csrf")
	if csrf == "" || !strings.Contains(page, "password") {
		t.Fatalf("登录方式页: %s", page)
	}

	// 绑定上游: 由已登录、带 CSRF 令牌的 POST 发起
	upstreamUser := conformance.TestUser{Key: "linked-" + rand.Text(), Email: "linked@example.test", Name: "Linked"}
	toUpstream := conformance.MustLocation(t, b.PostForm(t, h.issuer+"/account/link", url.Values{"csrf": {csrf}}))
	h.upstream.Approve(toUpstream.Query().Get("state"), upstreamUser)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	done := conformance.MustLocation(t, b.Get(t, back.String()))
	if done.Path != "/account/methods" || done.Query().Get("linked") != "1" {
		t.Fatalf("绑定之后到了 %s", done)
	}
	if page := conformance.Body(t, b.Get(t, done.String())); !strings.Contains(page, "已绑定到账号 "+member.Email) {
		t.Errorf("绑定成功的页面没写明绑到了哪个账号: %s", page)
	}
	if fi, err := h.app.Members().GetIdentity(ctx, h.upstream.URL, upstreamUser.Key); err != nil || fi == nil || fi.UserID != id {
		t.Fatalf("绑定之后上游身份归 %+v (%v)", fi, err)
	}
	if u, _ := h.app.Members().GetUserByID(ctx, id); u.Email != member.Email {
		t.Errorf("绑定改了邮箱: %q", u.Email)
	}
	// 没有 CSRF 令牌的提交被拒
	if resp := b.PostForm(t, h.issuer+"/account/link", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("没有 CSRF 令牌的绑定: %d", resp.StatusCode)
	}

	// 解绑 (还有口令, 可以去掉)
	if resp := b.PostForm(t, h.issuer+"/account/unlink", url.Values{"csrf": {csrf}, "provider": {h.upstream.URL}, "subject": {upstreamUser.Key}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("解绑: %d %s", resp.StatusCode, conformance.Body(t, resp))
	}
	if fi, _ := h.app.Members().GetIdentity(ctx, h.upstream.URL, upstreamUser.Key); fi != nil {
		t.Error("解绑之后上游身份还在")
	}
	// 再解绑一次 (已经没有了): 明说没有这个登录方式, 不当成功
	if resp := b.PostForm(t, h.issuer+"/account/unlink", url.Values{"csrf": {csrf}, "provider": {h.upstream.URL}, "subject": {upstreamUser.Key}}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("再解绑一次: %d, 期望 404", resp.StatusCode)
	}

	// 注销: 成员、口令、协议状态都清掉; 稳定键进墓碑; 会话结束
	u, _ := h.app.Members().GetUserByID(ctx, id)
	if resp := b.PostForm(t, h.issuer+"/account/delete", url.Values{"csrf": {csrf}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("注销: %d %s", resp.StatusCode, conformance.Body(t, resp))
	}
	if got, _ := h.app.Members().GetUserByID(ctx, id); got != nil {
		t.Error("注销之后成员还在")
	}
	for table, want := range map[string]int{
		"idp_local_passwords WHERE user_id = ?":          0,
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
