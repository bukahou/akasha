package embedapp_test

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
	localsql "github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
)

// 用法 ③ 的几条约定, 在示例应用上核对。

// 注销走身份内核: 本地账号模块的注销入口回配置错误 (它不清协议状态、不留稳定键的墓碑), 成员、口令都不动。
func TestUsage3_本地模块的注销入口不可用(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	ctx := context.Background()
	key := "del-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "Del"}
	id := h.ensurePasswordMember(t, member)
	proof := localaccount.Authentication{UserID: id, At: time.Now(), Level: localaccount.AssuranceAAL1, AMR: []string{"pwd"}}
	if _, err := h.app.Accounts().Deletion.Delete(ctx, proof, account.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) ||
		!strings.Contains(err.Error(), "Engine.DeleteAccount") {
		t.Errorf("本地模块的自助注销: %v, 期望配置错误并点名 Engine.DeleteAccount", err)
	}
	if _, err := h.app.Accounts().Admin.DeleteAccount(ctx, id, account.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Errorf("本地模块的管理员删人: %v, 期望配置错误", err)
	}
	if u, err := h.app.Members().GetUserByID(ctx, id); err != nil || u == nil || !u.Enabled {
		t.Fatalf("回了配置错误, 成员却被停用或删掉了: %+v (%v)", u, err)
	}
	var n int
	if err := h.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM idp_local_passwords WHERE user_id = ?", string(id)).Scan(&n); err != nil || n != 1 {
		t.Errorf("口令: %d 行 (%v), 期望还在", n, err)
	}
}

// 「已验证」分两列 (上游说的、本应用验证过的): 经上游另建的成员带着同一个「已验证」邮箱登录一次, 原来的口令成员照样能登录。
func TestUsage3_同邮箱的上游成员不挤掉口令成员(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	key := "pw-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "PW"}
	h.ensurePasswordMember(t, member)
	if loc := conformance.MustLocation(t, h.passwordSignInVia(t, h.browser(t), "/login?return=/account/methods", member)); loc.Path != "/account/methods" {
		t.Fatalf("对照: 口令登录到了 %s", loc)
	}
	// 另一个上游身份 (没绑在口令成员上, 按不认亲另建成员), 上游说邮箱就是这个、已验证
	other := conformance.TestUser{Key: "up-" + rand.Text(), Email: member.Email, Name: "Upstream"}
	h.signInVia(t, h.browser(t), "/login?return=/", other)
	if u := h.memberOf(t, other); u.ID == h.byKey[key] || !u.EmailVerified {
		t.Fatalf("上游成员: %+v (期望另建、令牌里照上游说的已验证)", u)
	}
	resp := h.passwordSignInVia(t, h.browser(t), "/login?return=/account/methods", member)
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("同一个邮箱的上游成员出现之后, 口令成员登录: %d %s", resp.StatusCode, conformance.Body(t, resp))
	}
}

// 只有上游身份的成员: 上游说验证过的邮箱不当成本应用验证过的 —— 找回口令找不到它 (信不会发到上游声称的地址);
// 本应用验证过的照常找得到 (阳性对照)。上游刷新改了地址时, 本应用那一列清零。
func TestUsage3_上游说的已验证不用于找回(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	ctx := context.Background()
	upstreamOnly := conformance.TestUser{Key: "up-" + rand.Text(), Email: "claimed-" + strings.ToLower(rand.Text()) + "@example.test", Name: "Up"}
	h.signInVia(t, h.browser(t), "/login?return=/", upstreamOnly)
	if u := h.memberOf(t, upstreamOnly); !u.EmailVerified {
		t.Fatalf("对照: 上游说邮箱已验证, 令牌里却不是: %+v", u)
	}
	key := "pw-" + strings.ToLower(rand.Text())
	local := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "PW"}
	h.ensurePasswordMember(t, local)

	box := make(chan string, 4)
	recovery := h.recoveryModule(t, box)
	if err := recovery.Recovery.Start(ctx, localaccount.RecoveryStart{Address: upstreamOnly.Email}); err != nil {
		t.Fatal(err)
	}
	if err := recovery.Recovery.Start(ctx, localaccount.RecoveryStart{Address: local.Email}); err != nil {
		t.Fatal(err)
	}
	got := receivedAddresses(box, 2, 3*time.Second)
	if !got[local.Email] {
		t.Fatalf("对照: 本应用验证过的邮箱没收到找回的信 (收到 %v)", got)
	}
	if got[upstreamOnly.Email] {
		t.Error("找回口令的信发到了上游声称的地址")
	}

	// 上游刷新改了地址: 本应用验证过的那一列说的是原来的地址, 清零
	id := h.memberOf(t, upstreamOnly).ID
	if err := h.app.Members().SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: upstreamOnly.Email, Verified: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := h.app.Members().FindByIdentifier(ctx, localaccount.Identifier{Kind: localaccount.IdentifierEmail, Value: upstreamOnly.Email}); !found {
		t.Fatal("对照: 本应用验证过之后按邮箱找不到")
	}
	moved := upstreamOnly
	moved.Email = "moved-" + strings.ToLower(rand.Text()) + "@example.test"
	h.signInVia(t, h.browser(t), "/login?return=/", moved)
	ids, err := h.app.Members().ListIdentifiers(ctx, id)
	if err != nil || len(ids) != 1 || ids[0].Value != moved.Email || ids[0].Verified {
		t.Errorf("上游改了地址之后: %+v (%v), 期望新地址、本应用没验证过", ids, err)
	}
}

// recoveryModule 在示例应用的成员表与本地账号表上另装一个开了找回的本地账号模块 (示例本身不配发信): 发出的信的收件地址进 box。
func (h *host) recoveryModule(t *testing.T, box chan<- string) *localaccount.Accounts {
	t.Helper()
	st, err := localsql.NewStore(h.db, localsql.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	m := h.app.Members()
	a, err := localaccount.NewAccounts(localaccount.Config{
		Users: m, Identifiers: m, Passwords: st, LoginCounters: memstore.NewCounters(), Codes: memstore.NewCodes(),
		Messages:  senderFunc(func(_ context.Context, msg messages.Message) error { box <- msg.To; return nil }),
		Keys:      localaccount.KeyRing{Codes: localaccount.KeySet{Current: []byte("0123456789abcdef0123456789abcdef")}},
		Policy:    localaccount.Policy{Identifiers: []localaccount.IdentifierKind{localaccount.IdentifierEmail}},
		SourceKey: func(context.Context) string { return "203.0.113.9" },
		Logger:    slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// receivedAddresses 等 box 里收到 n 封信或到了 wait (信在请求之外投递), 返回收件地址。
func receivedAddresses(box <-chan string, n int, wait time.Duration) map[string]bool {
	got := map[string]bool{}
	deadline := time.After(wait)
	for len(got) < n {
		select {
		case to := <-box:
			got[to] = true
		case <-deadline:
			return got
		}
	}
	return got
}

type senderFunc func(context.Context, messages.Message) error

func (f senderFunc) SendMessage(ctx context.Context, m messages.Message) error { return f(ctx, m) }

// 口令登录挡跨站的提交 (登录 CSRF: 让受害者登进攻击者的账号, 之后受害者点「绑定」, 绑上的是攻击者的账号)。
func TestUsage3_口令登录挡跨站的提交(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	key := "csrf-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "CSRF"}
	h.ensurePasswordMember(t, member)
	submit := func(headers map[string]string, host string) *http.Response {
		b := conformance.NewBrowser(t, headerTransport{base: h.target.HTTP.Transport, set: headers, host: host})
		return b.PostForm(t, h.issuer+"/login/password", url.Values{"email": {member.Email}, "password": {testPassword}, "return": {"/account/methods"}})
	}
	signedIn := func(resp *http.Response) bool {
		for _, c := range resp.Cookies() {
			if c.Name == "app_session" && c.Value != "" {
				return true
			}
		}
		return false
	}
	for name, c := range map[string]struct {
		headers map[string]string
		host    string
	}{
		"跨站 (Sec-Fetch-Site: cross-site)":   {headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example.test"}},
		"同站的另一个来源 (same-site)":              {headers: map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://sibling.example.test"}},
		"没有 Sec-Fetch-Site, Origin 是别的站":    {headers: map[string]string{"Origin": "https://attacker.example.test"}},
		"没有 Sec-Fetch-Site, Origin 与主机名都不对": {headers: map[string]string{"Origin": "https://attacker.example.test"}, host: "app.example.test"},
	} {
		if resp := submit(c.headers, c.host); resp.StatusCode != http.StatusForbidden || signedIn(resp) {
			t.Errorf("%s: %d, 登录了 %v; 期望 403、不建会话", name, resp.StatusCode, signedIn(resp))
		}
	}
	for name, c := range map[string]struct {
		headers map[string]string
		host    string
	}{
		"同源": {headers: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": h.issuer}},
		"没有 Sec-Fetch-Site, Origin 是本站":           {headers: map[string]string{"Origin": h.issuer}},
		"反向代理后面 (Host 不是对外的主机名), Origin 是 issuer": {headers: map[string]string{"Origin": h.issuer}, host: "internal.example.test"},
		"不是浏览器 (两个头都没有)":                          {},
	} {
		if resp := submit(c.headers, c.host); resp.StatusCode != http.StatusSeeOther || !signedIn(resp) {
			t.Errorf("%s: %d %s, 期望登录成功", name, resp.StatusCode, conformance.Body(t, resp))
		}
	}
}

// headerTransport 每个请求加上几个头 (浏览器会带的 Sec-Fetch-Site、Origin), host 非空时改掉 Host。
type headerTransport struct {
	base http.RoundTripper
	set  map[string]string
	host string
}

func (h headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range h.set {
		req.Header.Set(k, v)
	}
	if h.host != "" {
		req.Host = h.host
	}
	base := h.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// 有口令的成员绑了上游、之后经上游登录: 上游没给名字与头像时, 成员在本应用里的名字与头像不被清空; 邮箱也不被覆盖。
func TestUsage3_口令成员经上游登录不清空名字头像(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	ctx := context.Background()
	key := "pwn-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "本地的名字", Picture: "https://img.example.test/local.png"}
	id := h.ensurePasswordMember(t, member)
	b := h.browser(t)
	if loc := conformance.MustLocation(t, h.passwordSignInVia(t, b, "/login?return=/account/methods", member)); loc.Path != "/account/methods" {
		t.Fatalf("登录之后到了 %s", loc)
	}
	csrf := formFields(conformance.Body(t, b.Get(t, h.issuer+"/account/methods"))).Get("csrf")
	bare := conformance.TestUser{Key: "noname-" + rand.Text()} // 上游只给编号 (没有 profile、email 范围)
	toUpstream := conformance.MustLocation(t, b.PostForm(t, h.issuer+"/account/link", url.Values{"csrf": {csrf}}))
	h.upstream.Approve(toUpstream.Query().Get("state"), bare)
	b.Get(t, conformance.MustLocation(t, b.Get(t, toUpstream.String())).String())
	if fi, _ := h.app.Members().GetIdentity(ctx, h.upstream.URL, bare.Key); fi == nil || fi.UserID != id {
		t.Fatalf("没绑上: %+v", fi)
	}
	h.signInVia(t, h.browser(t), "/login?return=/", bare)
	u, err := h.app.Members().GetUserByID(ctx, id)
	if err != nil || u == nil {
		t.Fatal(err)
	}
	if u.Name != member.Name || u.AvatarURL != member.Picture || u.Email != member.Email {
		t.Errorf("经上游登录之后: 名字 %q、头像 %q、邮箱 %q; 期望不变", u.Name, u.AvatarURL, u.Email)
	}
}
