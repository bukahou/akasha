package federation

import (
	"log/slog"
	"time"
)

// GoogleIssuer Google 的 OIDC issuer。发现文档据此取得, 拿到授权端点/令牌端点/JWKS 地址 ——
// 与下游 RP 读 akasha 的发现文档是同一回事。
const GoogleIssuer = "https://accounts.google.com"

// googleName Google 上游在 URL 路径与 federated_identities.provider 列里的名字。
const googleName = "google"

// googlePrompt 发给 Google 授权页的 prompt: 总是显示账号选择器。
//
// # 为什么总是带 select_account
//
// 无会话设计的好处之一是"用户随时能换上游账号"(中枢会话会把人静默钉死在
// 第一次登录的那个账号上)。但 akasha 拆掉【自己的】会话, 拆不掉【上游的】——
// Google 那边登着一个账号时, 不带 prompt 的跳转会静默返回它, 用户连选的机会
// 都没有。带上 select_account 才真正把选择权还给用户。代价是多一次点击。
//
// # 为什么下游要求重新验证 (prompt=login) 时也发它
//
// Google 授权端点的 prompt 只认 none / consent / select_account; 发 login 或
// max_age=0, 它都只让用户选账号, 不要求重新输入凭据, id_token 里也不带 auth_time。
// 本服务因此做不到强制重新验证, 发现文档不声明 login, 这里也不假装去要。
const googlePrompt = "select_account"

// GoogleSettings Google 上游的部署参数。
type GoogleSettings struct {
	ClientID     string
	ClientSecret string
	// Issuer akasha 自己的 issuer; 给 Google 登记的回调地址由它生成 (见 CallbackURL)
	Issuer string
	// CookieSecret 往返状态 cookie 的签名密钥 (经 HKDF 派生后才使用)
	CookieSecret string
	// CookieSecure 状态 cookie 是否只走 https
	CookieSecure bool
	// FlowTTL 一次往返的有效期 (含用户在 Google 那边选账号、过 MFA 的时间)
	FlowTTL time.Duration
	// SafeNext 回跳目标的判据, 与 Handler 用的是同一个
	SafeNext func(next string) bool
	// Logger 见 OIDCSettings.Logger
	Logger *slog.Logger
}

// NewGoogleProvider 构造 Google 上游 (标准 OIDC)。不访问网络: 发现文档由
// Discover / RunDiscovery 去取, 取到之前用 Google 登录不可用。
//
// 凭证为空在这里就返回错误。凭证【错了】这里验证不出来 —— 发现文档是公开的,
// 拿错凭证也照样取得到; 要到第一次换票才暴露。
func NewGoogleProvider(s GoogleSettings) (*OIDCProvider, error) {
	return NewOIDCProvider(s.OIDC())
}

// OIDC Google 上游作为一个标准 OIDC 上游的完整参数 (名字、issuer、范围、prompt 都是 Google 的)。
func (s GoogleSettings) OIDC() OIDCSettings {
	return OIDCSettings{
		Name:         googleName,
		IssuerURL:    GoogleIssuer,
		ClientID:     s.ClientID,
		ClientSecret: s.ClientSecret,
		Scopes:       googleScopes(),
		Prompt:       googlePrompt,
		Issuer:       s.Issuer,
		CookieSecret: s.CookieSecret,
		CookieSecure: s.CookieSecure,
		FlowTTL:      s.FlowTTL,
		SafeNext:     s.SafeNext,
		Logger:       s.Logger,
	}
}

// googleScopes 向 Google 要的范围: openid 拿 id_token; email/profile 换取邮箱与展示名。
// 不多要 —— 请求越多权限, 用户越可能在同意页放弃。
func googleScopes() []string { return []string{"openid", "email", "profile"} }
