package idp_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// checkEvents 套件跑完后的事件: 各种事件都出现过; 没有一个事件带令牌形状的串或内部稳定键。
func (h *embeddedHost) checkEvents(t *testing.T) {
	h.mu.Lock()
	events := append([]audit.Event(nil), h.events...)
	internal := append([]string(nil), h.internal...)
	h.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range events {
		key := string(e.Kind)
		switch e.Kind {
		case audit.TokenIssued:
			key += "/" + e.Grant
			if e.Resource != "" {
				key += "/resource"
			}
		case audit.UpstreamFailed:
			key += "/" + e.Reason
		}
		seen[key] = true
		if e.Time.IsZero() {
			t.Errorf("事件 %s 没有时刻", e.Kind)
		}
		for _, v := range []string{string(e.UserID), e.Provider, e.Reason, e.ClientID, e.Resource, e.Scope, e.Grant} {
			if tokenShape.MatchString(v) {
				t.Errorf("事件 %s 里有令牌形状的串: %q", e.Kind, v)
			}
			for _, id := range internal {
				if id != "" && strings.Contains(v, id) {
					t.Errorf("事件 %s 里有内部稳定键", e.Kind)
				}
			}
		}
		// 判出重放的不说是谁的 (只带客户端、资源与条数)
		if e.Kind == audit.TokenCodeReplayDetected || e.Kind == audit.TokenRefreshReplayDetected {
			if e.UserID != "" || e.ClientID == "" {
				t.Errorf("事件 %s: %+v", e.Kind, e)
			}
			continue
		}
		// 上游登录失败时不知道是谁; 登出时 id_token_hint 认不出 (或没给) 也不知道
		if e.Kind != audit.UpstreamFailed && e.Kind != audit.SessionEnded && e.UserID == "" {
			t.Errorf("事件 %s 没有用户编号", e.Kind)
		}
	}
	for _, want := range []string{
		string(audit.UpstreamSignedIn), string(audit.UpstreamFailed) + "/banned",
		string(audit.ConsentGranted), string(audit.ConsentDenied), string(audit.ConsentRevoked),
		string(audit.TokenCodeReplayDetected), string(audit.TokenRefreshReplayDetected),
		string(audit.TokenIssued) + "/authorization_code", string(audit.TokenIssued) + "/refresh_token",
		string(audit.TokenIssued) + "/authorization_code/resource",
	} {
		if !seen[want] {
			t.Errorf("套件跑完没有出现 %s 事件 (出现过的: %v)", want, seen)
		}
	}
}

// tokenShape 令牌形状: JWT (头部是 base64url 的 JSON), 或 40 个字符以上的 base64url / 十六进制串
// (授权码、refresh、内部稳定键都是这种)。
var tokenShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.|[A-Za-z0-9_-]{40,}`)

// checkMount 端点挂在 /oauth 下, 发现文档仍在根下; 托管页不挂; 根下的协议路径不存在。
func (h *embeddedHost) checkMount(t *testing.T) {
	c := h.client(t)
	for path, want := range map[string]int{
		"/.well-known/openid-configuration":       http.StatusOK,
		"/.well-known/oauth-authorization-server": http.StatusOK,
		embedMount + "/jwks":                      http.StatusOK,
		"/jwks":                                   http.StatusNotFound,
		"/authorize":                              http.StatusNotFound,
		embedMount + "/.well-known/openid-configuration": http.StatusNotFound,
		"/login":                   http.StatusNotFound,
		"/consent":                 http.StatusNotFound,
		"/account/authorized-apps": http.StatusNotFound,
		"/federation/" + embedUpstream + "/start": http.StatusNotFound,
	} {
		resp, err := c.Get(h.issuer + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: %d, 期望 %d", path, resp.StatusCode, want)
		}
	}
	var doc map[string]any
	resp, err := c.Get(h.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := jsonDecode(resp, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != h.issuer || doc["authorization_endpoint"] != h.issuer+embedMount+"/authorize" ||
		doc["token_endpoint"] != h.issuer+embedMount+"/token" || doc["jwks_uri"] != h.issuer+embedMount+"/jwks" {
		t.Errorf("发现文档: issuer %v, authorize %v, token %v, jwks %v", doc["issuer"], doc["authorization_endpoint"], doc["token_endpoint"], doc["jwks_uri"])
	}
	if eps := h.engine.Endpoints(); len(eps) == 0 {
		t.Error("Endpoints 为空")
	} else {
		for _, ep := range eps {
			if !strings.HasPrefix(ep.Path, embedMount+"/") && !strings.HasPrefix(ep.Path, "/.well-known/") {
				t.Errorf("Endpoints 里的 %s 不在前缀下", ep.Path)
			}
		}
	}
}

// checkHandles 句柄与同意凭证: 伪造、改动、换用户、套到别的请求上都被拒; 正常的能续跑。
func (h *embeddedHost) checkHandles(t *testing.T) {
	ctx := t.Context()
	alice, bob := h.newAppUser(t, "alice"), h.newAppUser(t, "bob")
	who := idp.Authenticated{UserID: alice, At: time.Now()}

	handle := h.park(t, h.target.Login, "")
	payload, sig, _ := strings.Cut(handle, ".")
	forged := base64.RawURLEncoding.EncodeToString([]byte(`{"n":"/oauth/authorize?client_id=app-third-party","t":`+
		strconv.FormatInt(time.Now().Unix(), 10)+`}`)) + "." + sig
	for name, bad := range map[string]string{
		"随便一个串":       "not-a-handle",
		"签名被改":        payload + "." + flipFirst(sig),
		"签名末位多余的比特被改": payload + "." + flipLast(sig),
		"内容被改、签名照旧":   forged,
		"空串":          "",
	} {
		if _, err := h.engine.ContinueAuthorize(ctx, bad, who); !errors.Is(err, idp.ErrInvalidHandle) {
			t.Errorf("%s: %v, 期望 ErrInvalidHandle", name, err)
		}
		if _, err := h.engine.DenyAuthorize(ctx, bad, "access_denied", ""); !errors.Is(err, idp.ErrInvalidHandle) {
			t.Errorf("%s (拒绝): %v, 期望 ErrInvalidHandle", name, err)
		}
	}
	// 对照: 原样的句柄能续跑 (标了免同意的客户端: 直接签授权码)
	res, err := h.engine.ContinueAuthorize(ctx, handle, who)
	if err != nil || !strings.Contains(res.RedirectURL, "code=") {
		t.Fatalf("对照: 原样的句柄续跑: %+v %v", res, err)
	}
	if _, err := h.engine.DenyAuthorize(ctx, handle, "not_a_code", ""); err == nil {
		t.Error("不在允许之列的错误码被回投了")
	}
	if _, err := h.engine.DenyAuthorize(ctx, handle, "access_denied", "bad \"quote\""); err == nil {
		t.Error("说明里的引号被放进了协议字段")
	}

	// 同意凭证: 要问同意的客户端
	ticketFor := func(user account.UserID) string {
		t.Helper()
		// 每次一个不同的 state: 两个请求的内容不同
		res, err := h.engine.ContinueAuthorize(ctx, h.parkWithState(t, h.target.ThirdParty, "", rand.Text()), idp.Authenticated{UserID: user, At: time.Now()})
		if err != nil || res.Consent == nil || res.Consent.Ticket == "" {
			t.Fatalf("没有交回要问的内容: %+v %v", res, err)
		}
		if strings.Contains(res.Consent.Ticket, string(user)) {
			t.Error("同意凭证里有用户编号")
		}
		return res.Consent.Ticket
	}
	ticketA, ticketB := ticketFor(alice), ticketFor(alice)
	if _, err := h.engine.ApproveConsent(ctx, ticketA, idp.Authenticated{UserID: bob, At: time.Now()}); !errors.Is(err, idp.ErrInvalidHandle) {
		t.Errorf("给 alice 的凭证由 bob 允许: %v, 期望 ErrInvalidHandle", err)
	}
	if _, err := h.engine.DenyConsent(ctx, ticketA, idp.Authenticated{UserID: bob, At: time.Now()}); !errors.Is(err, idp.ErrInvalidHandle) {
		t.Errorf("给 alice 的凭证由 bob 拒绝: %v, 期望 ErrInvalidHandle", err)
	}
	payloadA, _, _ := strings.Cut(ticketA, ".")
	_, sigB, _ := strings.Cut(ticketB, ".")
	if _, err := h.engine.ApproveConsent(ctx, payloadA+"."+sigB, who); !errors.Is(err, idp.ErrInvalidHandle) {
		t.Errorf("一个请求的允许套到另一个请求上: %v, 期望 ErrInvalidHandle", err)
	}
	if _, err := h.engine.ApproveConsent(ctx, ticketA, idp.Authenticated{UserID: alice}); err == nil {
		t.Error("没有登录时刻的允许被接受了")
	}
	target, err := h.engine.ApproveConsent(ctx, ticketA, who)
	if err != nil || !strings.Contains(target, "code=") {
		t.Errorf("对照: 本人允许: %q %v", target, err)
	}
	apps, err := h.engine.AuthorizedApps(ctx, alice)
	if err != nil || len(apps) != 1 || apps[0].ClientID != h.target.ThirdParty.ID {
		t.Errorf("允许之后 alice 授权过的应用: %+v %v", apps, err)
	}
	// 句柄不能当同意凭证用, 反之亦然 (两种密钥互相独立)
	if _, err := h.engine.ApproveConsent(ctx, h.park(t, h.target.ThirdParty, ""), who); !errors.Is(err, idp.ErrInvalidHandle) {
		t.Errorf("请求句柄当同意凭证: %v", err)
	}
	if _, err := h.engine.ContinueAuthorize(ctx, ticketB, who); !errors.Is(err, idp.ErrInvalidHandle) {
		t.Errorf("同意凭证当请求句柄: %v", err)
	}
}

// checkDisabledContinue 应用的会话还在, 账号却已停用: 续跑回投 access_denied (state 原样), 不签授权码。
func (h *embeddedHost) checkDisabledContinue(t *testing.T) {
	user := h.newAppUser(t, "disabled-later")
	handle := h.park(t, h.target.Login, "")
	if err := h.accounts.SetEnabled(user, false); err != nil {
		t.Fatal(err)
	}
	res, err := h.engine.ContinueAuthorize(t.Context(), handle, idp.Authenticated{UserID: user, At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(res.RedirectURL)
	if err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st-embedded" || u.Query().Has("code") {
		t.Errorf("停用的用户续跑: %q, 期望回投 access_denied", res.RedirectURL)
	}
}

// checkDisabledDenyConsent 同意界面显示之后账号被停用, 用户再点拒绝: 回投的说明是账号停用 (不是用户拒绝),
// 记一条 consent.denied 事件, 原因是账号停用 (不是用户自己的决定)。
func (h *embeddedHost) checkDisabledDenyConsent(t *testing.T) {
	ctx := t.Context()
	user := h.newAppUser(t, "disabled-before-deny")
	who := idp.Authenticated{UserID: user, At: time.Now()}
	handle := h.parkWithState(t, h.target.ThirdParty, "", "st-deny")
	res, err := h.engine.ContinueAuthorize(ctx, handle, who)
	if err != nil || res.Consent == nil {
		t.Fatalf("没有交回要问的内容: %+v %v", res, err)
	}
	if res.Consent.Handle != handle {
		t.Errorf("要问的内容里的句柄 %q, 期望就是续跑用的那个", res.Consent.Handle)
	}
	if err := h.accounts.SetEnabled(user, false); err != nil {
		t.Fatal(err)
	}
	target, err := h.engine.DenyConsent(ctx, res.Consent.Ticket, who)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target)
	if err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("error_description") != "the account is disabled" ||
		u.Query().Get("state") != "st-deny" || u.Query().Has("code") {
		t.Errorf("停用的用户拒绝同意: %q, 期望回投 access_denied、说明是账号停用", target)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var denied []audit.Event
	for _, e := range h.events {
		if e.Kind == audit.ConsentDenied && e.UserID == user {
			denied = append(denied, e)
		}
	}
	if len(denied) != 1 || denied[0].Reason != audit.ReasonAccountDisabled || denied[0].ClientID != h.target.ThirdParty.ID {
		t.Errorf("停用的用户点拒绝之后的 consent.denied 事件: %+v, 期望一条、原因 %s", denied, audit.ReasonAccountDisabled)
	}
}

// checkNotAdmitted 账号策略不准建号的新身份在一次授权中经上游登录: 应用收到的原因是 not_admitted
// (与账号停用的 banned 分开), 带着这次请求的句柄; 应用据此回投的说明是「不准登录」。
func (h *embeddedHost) checkNotAdmitted(t *testing.T) {
	b := conformance.NewBrowser(t, nil)
	q := url.Values{
		"response_type": {"code"}, "client_id": {h.target.Login.ID}, "redirect_uri": {h.target.Login.RedirectURI}, "scope": {"openid"},
		"state": {"st-not-admitted"}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
	}
	resume := conformance.MustLocation(t, b.Get(t, h.issuer+embedMount+"/authorize?"+q.Encode()))
	user := conformance.TestUser{Key: notAdmittedPrefix + rand.Text(), Email: "na@example.test", Name: "Not Admitted"}
	back := conformance.MustLocation(t, h.signInVia(t, b, resume.RequestURI(), user))
	if back.Query().Get("error") != "access_denied" || back.Query().Get("error_description") != "the account is not permitted to sign in" ||
		back.Query().Get("state") != "st-not-admitted" {
		t.Errorf("不准建号的身份: 回到了 %s, 期望回投 access_denied、说明是不准登录", back)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	last := h.failures[len(h.failures)-1]
	if last.Reason != federation.ReasonNotAdmitted || last.Handle != resume.Query().Get("next") {
		t.Errorf("应用收到的失败: 原因 %q、句柄对得上 = %v; 期望 %q 与这次请求的句柄", last.Reason,
			last.Handle == resume.Query().Get("next"), federation.ReasonNotAdmitted)
	}
	notified := false
	for _, e := range h.events {
		if e.Kind == audit.UpstreamFailed && e.Reason == federation.ReasonNotAdmitted {
			notified = true
		}
	}
	if !notified {
		t.Error("没有 upstream.failed / not_admitted 事件")
	}
}

// checkMaxAge 登录时刻超出 max_age 时要求重新确认身份; 新的登录时刻通过; 登录时刻为零值或在将来时拒绝。
func (h *embeddedHost) checkMaxAge(t *testing.T) {
	ctx := t.Context()
	user := h.newAppUser(t, "max-age")
	handle := h.park(t, h.target.Login, "60")
	if _, err := h.engine.ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: user, At: time.Now().Add(-2 * time.Minute)}); !errors.Is(err, idp.ErrReauthenticate) {
		t.Errorf("两分钟前登录、max_age=60: %v, 期望 ErrReauthenticate", err)
	}
	for name, at := range map[string]time.Time{"零值": {}, "在将来": time.Now().Add(time.Hour)} {
		if _, err := h.engine.ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: user, At: at}); err == nil {
			t.Errorf("登录时刻%s: 被接受了", name)
		}
	}
	res, err := h.engine.ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: user, At: time.Now()})
	if err != nil || !strings.Contains(res.RedirectURL, "code=") {
		t.Errorf("刚登录: %+v %v", res, err)
	}

	// max_age=0: 停车之后才登录的算满足 (否则永远要重新登录); 停车之前登录的要重新登录
	zero := h.park(t, h.target.Login, "0")
	if _, err := h.engine.ContinueAuthorize(ctx, zero, idp.Authenticated{UserID: user, At: time.Now().Add(-2 * time.Minute)}); !errors.Is(err, idp.ErrReauthenticate) {
		t.Errorf("两分钟前登录、max_age=0: %v, 期望 ErrReauthenticate", err)
	}
	if res, err := h.engine.ContinueAuthorize(ctx, zero, idp.Authenticated{UserID: user, At: time.Now()}); err != nil || !strings.Contains(res.RedirectURL, "code=") {
		t.Errorf("停车之后登录、max_age=0: %+v %v, 期望签出授权码", res, err)
	}

	// 同意界面: 停车之后登录, 在界面上停留得比 max_age 久, 点允许照样签码 (不回到重新登录的循环)
	consentHandle := h.parkWithState(t, h.target.ThirdParty, "0", rand.Text())
	signedIn := idp.Authenticated{UserID: user, At: time.Now()}
	asked, err := h.engine.ContinueAuthorize(ctx, consentHandle, signedIn)
	if err != nil || asked.Consent == nil {
		t.Fatalf("max_age=0 的同意: %+v %v", asked, err)
	}
	time.Sleep(10 * time.Millisecond)
	if target, err := h.engine.ApproveConsent(ctx, asked.Consent.Ticket, signedIn); err != nil || !strings.Contains(target, "code=") {
		t.Errorf("在同意界面停留之后允许、max_age=0: %q %v, 期望签出授权码", target, err)
	}
}

// newAppUser 在应用的账号存储里直接建一个可用的账号 (应用自己的本地账号)。
func (h *embeddedHost) newAppUser(t *testing.T, label string) account.UserID {
	t.Helper()
	sum := sha256.Sum256([]byte(label + rand.Text()))
	u := &account.User{InternalID: base64.RawURLEncoding.EncodeToString(sum[:]), Email: label + "@example.test", Enabled: true}
	if err := h.accounts.CreateUserWithIdentity(context.Background(), u, &account.FederatedIdentity{Provider: "local", Subject: label + rand.Text()}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.internal = append(h.internal, u.InternalID)
	h.mu.Unlock()
	return u.ID
}

// park 发一个授权请求 (c 是客户端; maxAge 非空时带上), 返回库交给应用的请求句柄。
func (h *embeddedHost) park(t *testing.T, c conformance.ClientFixture, maxAge string) string {
	t.Helper()
	return h.parkWithState(t, c, maxAge, "st-embedded")
}

func (h *embeddedHost) parkWithState(t *testing.T, c conformance.ClientFixture, maxAge, state string) string {
	t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI}, "scope": {"openid"},
		"state": {state}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
	}
	if maxAge != "" {
		q.Set("max_age", maxAge)
	}
	resp, err := h.client(t).Get(h.issuer + embedMount + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := resp.Location()
	if err != nil || loc.Path != "/app/continue" {
		t.Fatalf("授权请求没有停车到应用的续跑页: %d %v", resp.StatusCode, err)
	}
	return loc.Query().Get("next")
}

// client 不跟随跳转、带 cookie 的客户端。
func (h *embeddedHost) client(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func flipFirst(s string) string {
	if strings.HasPrefix(s, "A") {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

// flipSignature 改 JWT 签名段的第一个字符 (仍是合法的 base64url): 每一位都是数据, 签名一定变。
func flipSignature(token string) string {
	i := strings.LastIndexByte(token, '.') + 1
	return token[:i] + flipFirst(token[i:])
}

// flipLast 改最后一个字符 (base64 的最后一个字符只有一部分比特有效, 改它可能只改了多余的比特:
// 宽松的解码会把它读成同样的字节)。
func flipLast(s string) string {
	if strings.HasSuffix(s, "A") {
		return s[:len(s)-1] + "B"
	}
	return s[:len(s)-1] + "A"
}

func jsonDecode(resp *http.Response, v any) error { return json.NewDecoder(resp.Body).Decode(v) }

// maxCookieBytes 浏览器对单个 cookie (名字 + 值) 的上限约 4096 字节; 留出余量 (与 cmd/akasha 的同名常量相同)。
const maxCookieBytes = 4000

// checkLongestRoundTrip 查询串到上限 (op.MaxAuthorizeQueryLength) 的授权请求, 经应用的登录页走一趟上游:
// 出发时写下的每个 cookie 都不超过浏览器的上限; 回来之后应用拿到的续跑地址与出发前逐字相同 (句柄完整),
// 放句柄的 cookie 被清掉, 续跑签出授权码。
func (h *embeddedHost) checkLongestRoundTrip(t *testing.T) {
	b := conformance.NewBrowser(t, nil)
	q := url.Values{
		"response_type": {"code"}, "client_id": {h.target.Login.ID}, "redirect_uri": {h.target.Login.RedirectURI},
		"scope": {"openid email profile offline_access"}, "nonce": {"n"}, "code_challenge": {strings.Repeat("c", 43)},
		"code_challenge_method": {"S256"}, "ui_locales": {"ja en"},
	}
	q.Set("state", strings.Repeat("s", op.MaxAuthorizeQueryLength-len(q.Encode())-len("&state=")))
	if n := len(q.Encode()); n != op.MaxAuthorizeQueryLength {
		t.Fatalf("装置不对: 查询串 %d 字节", n)
	}
	resume := conformance.MustLocation(t, b.Get(t, h.issuer+embedMount+"/authorize?"+q.Encode()))
	if resume.Path != "/app/continue" {
		t.Fatalf("最长的请求没有停车到续跑页: %s", resume)
	}
	start := conformance.MustLocation(t, b.Get(t, h.issuer+"/app/login?return="+url.QueryEscape(resume.RequestURI())))
	begin := b.Get(t, h.issuer+start.RequestURI())
	cookies := begin.Cookies()
	if len(cookies) == 0 {
		t.Fatal("出发时没有写 cookie")
	}
	for _, c := range cookies {
		if n := len(c.Name) + 1 + len(c.Value); n > maxCookieBytes {
			t.Errorf("上游往返的 cookie %s… 有 %d 字节, 超过 %d —— 浏览器会悄悄丢掉它", c.Name[:min(len(c.Name), 16)], n, maxCookieBytes)
		} else {
			t.Logf("上游往返的 cookie: %d 字节", n)
		}
	}
	toUpstream := conformance.MustLocation(t, begin)
	user := conformance.TestUser{Key: "longest-" + rand.Text(), Email: "longest@example.test", Name: "Longest"}
	h.upstream.Approve(toUpstream.Query().Get("state"), user)
	back := conformance.MustLocation(t, b.Get(t, toUpstream.String()))
	done := b.Get(t, back.String())
	if got := conformance.MustLocation(t, done); got.RequestURI() != resume.RequestURI() {
		t.Fatalf("回来之后的续跑地址与出发前不同 (句柄没有完整换回)\n  得到 %.120s…\n  期望 %.120s…", got.RequestURI(), resume.RequestURI())
	}
	for _, c := range done.Cookies() {
		if strings.HasPrefix(c.Name, embedCookiePrefix+"h_") && c.MaxAge >= 0 {
			t.Errorf("放句柄的 cookie 没有清掉: %s", c.Name)
		}
	}
	code := conformance.MustLocation(t, b.Get(t, h.issuer+resume.RequestURI()))
	if code.Query().Get("code") == "" || code.Query().Get("state") != q.Get("state") {
		t.Errorf("最长的请求续跑之后: %.200s, 期望带授权码与原样的 state 回到客户端", code)
	}
}

// checkEndSession 应用的登出钩子: 只在登出请求合规时调; 拿到的用户是 id_token_hint 认出的那个; 钩子能清
// 应用的会话 cookie, 改不了库的回跳; 钩子 panic 或出错时登出照常回跳, 记 session.ended (hook_failed)。
func (h *embeddedHost) checkEndSession(t *testing.T) {
	b := conformance.NewBrowser(t, nil)
	user := conformance.TestUser{Key: "logout-" + rand.Text(), Email: "logout@example.test", Name: "Logout"}
	idToken := h.idTokenFor(t, b, user)
	member := h.userOf(t, user).ID
	login := h.target.Login
	calls := func() []idp.EndSessionRequest {
		h.mu.Lock()
		defer h.mu.Unlock()
		out := append([]idp.EndSessionRequest(nil), h.endSessions...)
		h.endSessions = nil
		return out
	}
	calls()
	logout := func(q url.Values) *http.Response {
		return b.Get(t, h.issuer+embedMount+"/end_session?"+q.Encode())
	}
	valid := url.Values{"id_token_hint": {idToken}, "client_id": {login.ID}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}, "state": {"st-out"}}

	// 不合规的请求: 照旧不回跳 (或照旧回跳), 但不调钩子
	tampered := flipSignature(idToken)
	for name, q := range map[string]url.Values{
		"hint 签名被改":            {"id_token_hint": {tampered}, "client_id": {login.ID}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"hint 与 client_id 对不上": {"id_token_hint": {idToken}, "client_id": {h.target.OtherLogin.ID}, "post_logout_redirect_uri": {login.PostLogoutRedirectURI}},
		"参数重复":                 {"id_token_hint": {idToken}, "client_id": {login.ID, login.ID}},
		"回跳不在名单里":              {"id_token_hint": {idToken}, "client_id": {login.ID}, "post_logout_redirect_uri": {"https://evil.example.test/"}},
	} {
		logout(q)
		if got := calls(); len(got) != 0 {
			t.Errorf("%s: 调了登出钩子 %+v", name, got)
		}
	}
	if h.session(b.Get(t, h.issuer+"/app/apps").Request) == nil {
		t.Fatal("对照: 不合规的登出之后应用的会话应当还在")
	}

	// 合规的请求: 调钩子 (认出的是这个用户), 应用清掉会话, 库照常回跳
	resp := logout(valid)
	if loc := conformance.MustLocation(t, resp); !strings.HasPrefix(loc.String(), login.PostLogoutRedirectURI) || loc.Query().Get("state") != "st-out" {
		t.Errorf("合规的登出回跳到 %s", loc)
	}
	if got := calls(); len(got) != 1 || got[0].UserID != member || got[0].ClientID != login.ID {
		t.Errorf("登出钩子收到 %+v, 期望一次、用户 %q、客户端 %q", got, member, login.ID)
	}
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || (c.Name == sessionCookie && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("合规的登出响应里没有清应用会话的 cookie")
	}
	// 没有回跳目标、没有 hint 也合规: 调钩子, 用户为空 (应用不动会话)
	logout(url.Values{})
	if got := calls(); len(got) != 1 || got[0].UserID != "" {
		t.Errorf("没有参数的登出: 钩子收到 %+v, 期望一次、用户为空", got)
	}

	// 钩子 panic 或出错 (还想改响应): 照常回跳, 记 session.ended / hook_failed
	for _, mode := range []string{"panic", "error"} {
		h.mu.Lock()
		h.endSessionMode = mode
		h.mu.Unlock()
		resp := logout(valid)
		if loc, err := resp.Location(); err != nil || !strings.HasPrefix(loc.String(), login.PostLogoutRedirectURI) || resp.StatusCode != http.StatusFound {
			t.Errorf("钩子 %s: %d %v, 期望照常回跳到登出回跳地址", mode, resp.StatusCode, loc)
		}
		if body := conformance.Body(t, resp); strings.Contains(body, "app error") {
			t.Errorf("钩子 %s: 它写的正文进了响应", mode)
		}
	}
	h.mu.Lock()
	h.endSessionMode = ""
	failed := 0
	for _, e := range h.events {
		if e.Kind == audit.SessionEnded && e.Reason == audit.ReasonHookFailed && e.UserID == member {
			failed++
		}
	}
	h.mu.Unlock()
	if failed != 2 {
		t.Errorf("hook_failed 的 session.ended 事件 %d 条, 期望 2", failed)
	}
}

// idTokenFor 经应用登录 user, 走完一次授权码换令牌, 返回 id_token。
func (h *embeddedHost) idTokenFor(t *testing.T, b *conformance.Browser, user conformance.TestUser) string {
	t.Helper()
	verifier := rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	c := h.target.Login
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI}, "scope": {"openid"}, "state": {"st"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	back := h.signIn(t, b, b.Get(t, h.issuer+embedMount+"/authorize?"+q.Encode()), user)
	code := conformance.MustLocation(t, b.Get(t, h.issuer+conformance.MustLocation(t, back).RequestURI())).Query().Get("code")
	req, err := http.NewRequest(http.MethodPost, h.issuer+embedMount+"/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.RedirectURI}, "code_verifier": {verifier},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.ID), url.QueryEscape(c.Secret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil || tokens.IDToken == "" {
		t.Fatalf("换令牌: %d %v", resp.StatusCode, err)
	}
	return tokens.IDToken
}
