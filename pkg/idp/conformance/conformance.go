// Package conformance 身份服务的 HTTP 黑盒测试。
//
// 只通过 HTTP 观察被测服务: 状态码、跳转、响应头、JSON、令牌解码后的内容; 不读它的数据库,
// 不调它的函数。任何宿主都可以在自己的测试里跑: 起好服务, 按 Target 各字段的要求预先登记
// 测试用的客户端与资源, 调 Run。端点地址一律从发现文档取, 不假设路径。
//
// 「确认身份」与「在同意页上点允许或拒绝」随宿主而不同 (上游登录、本地账号、整页替换的
// 同意页), 由 Target 的钩子完成; 套件本身不解析任何页面。
//
// 每次 Run 生成新的测试用户 (Key 带随机部分): 不同的运行互不干扰, 库里已有的数据也不影响结果。
// 子测试按顺序跑, 不并行。
package conformance

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// Target 被测的宿主。
type Target struct {
	// Issuer 被测服务的 issuer: 令牌的 iss, 两份发现文档在它的 /.well-known/ 下
	Issuer string
	// HTTP 访问被测服务用的客户端: 后信道请求 (换令牌、发现文档等) 用它, 测试浏览器用它的
	// Transport。nil = http.DefaultClient
	HTTP *http.Client

	// SignIn 让 user 在被测服务上确认身份。
	//
	// login 是授权请求停车之后被测服务给浏览器的响应: 一个跳转, 目标在被测服务自己的地址上
	// (登录页或确认身份的页面)。宿主驱动浏览器走完确认身份, 返回被测服务确认身份之后给出的
	// 第一个响应 (通常是一个跳转, 不要跟随它), 套件从这里接着走。
	//
	// 同一个 user 每次都要被认成同一个人; 不同 Key 的是不同的人。宿主第一次见到某个 Key 时
	// 按 TestUser 的资料建出这个人, 之后每次确认身份都用 TestUser 的资料 (邮箱、名字、头像) 更新他。
	SignIn func(t *testing.T, b *Browser, login *http.Response, user TestUser) *http.Response

	// Consent 浏览器停在同意页上 (page 是被测服务回的那个页面, 200)。宿主替用户点「允许」
	// (allow) 或「拒绝」, 返回提交后被测服务的响应 (不要跟随它的跳转)。
	// 页面不是同意页时, 钩子让测试失败。
	Consent func(t *testing.T, b *Browser, page *http.Response, allow bool) *http.Response

	// RevokeConsent 用户在被测服务上收回自己对 clientID 的授权 (resource 空 = 登录的授权, 否则是
	// 给那个资源的授权)。b 是新开的浏览器, 需要确认身份时宿主用 user 去确认; 撤销没成功时钩子让
	// 测试失败。nil = 不测这一项。
	RevokeConsent func(t *testing.T, b *Browser, user TestUser, clientID, resource string)

	// InternalIDs 宿主内部用来认这个人、绝不能出现在令牌与 /userinfo 里的值 (例如用户表的
	// 主键、内部稳定键)。套件在 user 至少确认过一次身份之后调它。nil = 不查这一项
	// (仍然查令牌里没有约定之外的 claim)。
	InternalIDs func(t *testing.T, user TestUser) []string

	// DisableUser 宿主把这个人设为现在不能用 (例如封禁)。套件在 user 至少确认过一次身份之后调它,
	// 之后验证: 他手里的 refresh 换不到新令牌、access_token 在 /userinfo 被拒、新的授权在确认
	// 身份之后按规范回投 access_denied。设置没成功时钩子让测试失败。nil = 不测这一组。
	DisableUser func(t *testing.T, user TestUser)

	// Login 部署者自己的应用的登录客户端: 机密客户端, 标了免同意; Resource 的 sector 就是它。
	// RedirectURI 是一个固定的 https 回调。PostLogoutRedirectURI 只登记为它的登出回跳地址,
	// 不登记在别的客户端名下 (空 = 不测登出回跳)。
	Login ClientFixture
	// OtherLogin 另一个应用的登录客户端: 机密客户端, 标了免同意, 是另一个 sector。
	OtherLogin ClientFixture
	// ThirdParty 没标免同意的机密客户端, RedirectURI 是一个固定的 https 回调 (不回调到本机)。
	ThirdParty ClientFixture
	// Public 没标免同意的公开客户端 (没有 secret), RedirectURI 回调到本机 (127.0.0.1 或 localhost)。
	Public ClientFixture
	// Resource 登记的一个资源, sector 是 Login。
	Resource ResourceFixture
	// MetadataClient 按网址认的客户端 (Client ID Metadata Document); nil = 不测这一组。
	MetadataClient *MetadataClientFixture

	// AMR SignIn 确认身份的方式写进 id_token 的 amr (RFC 8176, 按顺序); nil = id_token 里不得有 amr
	// (托管形、不给认证方式的宿主)。刷新签出的 id_token 要沿用它。
	AMR []string
}

// TestUser 一个测试用户。套件生成, 宿主据此建人 (见 Target.SignIn)。
type TestUser struct {
	// Key 宿主据此认出这个人 (例如上游身份的编号)。每次 Run 都不同
	Key string
	// Email 邮箱, 已验证
	Email string
	// Name 展示名
	Name string
	// Picture 头像地址
	Picture string
}

// ClientFixture 宿主预先登记的一个客户端。
type ClientFixture struct {
	ID string
	// Secret 明文; 空 = 公开客户端
	Secret string
	// RedirectURI 授权请求用的回调地址, 登记在这个客户端名下
	RedirectURI string
	// PostLogoutRedirectURI 登记的登出回跳地址; 空 = 没有
	PostLogoutRedirectURI string
}

// ResourceFixture 宿主预先登记的一个资源 (应用的接口)。
type ResourceFixture struct {
	// URI 资源地址 (授权请求与换令牌时的 resource, 访问令牌的 aud)
	URI string
	// Scope 登记的范围之一
	Scope string
	// AccessTokenTTL 登记的访问令牌时长
	AccessTokenTTL time.Duration
}

// MetadataClientFixture 按网址认的客户端。宿主开着按网址认, 可信前缀覆盖 ClientID、
// 不覆盖 UntrustedClientID; 两个网址的说明文档都能取到, 内容合格 (公开客户端, client_id 是
// 它自己的网址, redirect_uris 里有 RedirectURI)。
type MetadataClientFixture struct {
	ClientID          string
	UntrustedClientID string
	RedirectURI       string
}

// Run 跑全部黑盒测试。
func Run(t *testing.T, target Target) {
	t.Helper()
	s := newSuite(t, target)
	t.Run("发现文档与公钥集", s.testDiscovery)
	t.Run("授权请求的错误", s.testAuthorizeErrors)
	t.Run("prompt=none", s.testPromptNone)
	t.Run("授权码与PKCE", s.testCodeFlow)
	t.Run("换令牌时的客户端认证", s.testClientAuth)
	t.Run("令牌内容", s.testTokenContent)
	t.Run("userinfo", s.testUserinfo)
	t.Run("刷新", s.testRefresh)
	t.Run("客户端撤销", s.testRevoke)
	t.Run("登出回跳", s.testLogout)
	t.Run("sub", s.testSubjects)
	t.Run("同意", s.testConsent)
	t.Run("资源令牌", s.testResource)
	t.Run("按网址认客户端", s.testMetadataClient)
	t.Run("停用的账号", s.testDisabledUser)
}

// suite 一次 Run 的共用状态。
type suite struct {
	target    Target
	issuer    *url.URL
	transport http.RoundTripper
	// back 后信道用: 不带 cookie, 不跟随跳转
	back *http.Client
	// endpoints 发现文档里的端点地址
	endpoints endpoints
	// discovery openid-configuration 的内容
	discovery map[string]any
	keys      *keySet
	runID     string
	users     atomic.Int64
}

type endpoints struct {
	authorize, token, userinfo, endSession, revocation, jwks string
}

func newSuite(t *testing.T, target Target) *suite {
	t.Helper()
	switch {
	case target.Issuer == "":
		t.Fatal("Target.Issuer 为空")
	case target.SignIn == nil || target.Consent == nil:
		t.Fatal("Target.SignIn 与 Target.Consent 都必填")
	case target.Login.ID == "" || target.OtherLogin.ID == "" || target.ThirdParty.ID == "" || target.Public.ID == "":
		t.Fatal("Target 的四个客户端都必填")
	case target.Login.Secret == "" || target.OtherLogin.Secret == "" || target.ThirdParty.Secret == "":
		t.Fatal("Login、OtherLogin、ThirdParty 是机密客户端, Secret 必填")
	case target.Public.Secret != "":
		t.Fatal("Public 是公开客户端, 不能有 Secret")
	case target.Resource.URI == "" || target.Resource.Scope == "" || target.Resource.AccessTokenTTL <= 0:
		t.Fatal("Target.Resource 的 URI、Scope、AccessTokenTTL 都必填")
	}
	issuer, err := url.Parse(target.Issuer)
	if err != nil || issuer.Scheme == "" || issuer.Host == "" {
		t.Fatalf("Target.Issuer 不是绝对地址: %q", target.Issuer)
	}
	httpClient := target.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	transport := httpClient.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	runID := make([]byte, 6)
	if _, err := rand.Read(runID); err != nil {
		t.Fatal(err)
	}
	s := &suite{
		target:    target,
		issuer:    issuer,
		transport: transport,
		back: &http.Client{
			Transport:     transport,
			Timeout:       httpClient.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		runID: hex.EncodeToString(runID),
	}
	s.discovery = s.fetchDiscovery(t, "/.well-known/openid-configuration")
	for field, dst := range map[string]*string{
		"authorization_endpoint": &s.endpoints.authorize,
		"token_endpoint":         &s.endpoints.token,
		"userinfo_endpoint":      &s.endpoints.userinfo,
		"end_session_endpoint":   &s.endpoints.endSession,
		"revocation_endpoint":    &s.endpoints.revocation,
		"jwks_uri":               &s.endpoints.jwks,
	} {
		v, _ := s.discovery[field].(string)
		if v == "" {
			t.Fatalf("发现文档缺 %s", field)
		}
		*dst = v
	}
	s.keys = &keySet{suite: s}
	s.keys.refresh(t)
	return s
}

// newUser 一个本次运行独有的测试用户。label 只为便于辨认。
func (s *suite) newUser(label string) TestUser {
	key := fmt.Sprintf("conformance-%s-%s-%d", s.runID, label, s.users.Add(1))
	return TestUser{
		Key:     key,
		Email:   key + "@example.test",
		Name:    "Conformance " + label,
		Picture: "https://img.example.test/" + key + ".png",
	}
}

// newBrowser 一个空 cookie 的浏览器。
func (s *suite) newBrowser(t *testing.T) *Browser {
	t.Helper()
	return newBrowser(t, s.transport)
}
