package federation

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// OIDCUpstream 一个标准 OIDC 上游的说明。应用只给这些, 上游由库构造 (见 Build): 给上游登记的回调地址
// (只由库的 issuer、路径前缀与 Name 推出: <issuer><mount>/federation/<Name>/callback)、
// 往返状态 cookie 的密钥与 Secure、回跳目标的判据与日志, 都由库按自己的配置补上 —— 应用不用、也不能
// 各填一份 (填错了登录走不完, 或者回跳判据与库的不一致)。
type OIDCUpstream struct {
	// Name 上游在 URL 路径里的名字: <mount>/federation/<Name>/start 与 …/callback。只能用小写字母、
	// 数字、- 与 _; 一个库里不能重复
	Name string
	// IdentityKey 交给账号存储的上游身份键 (UpstreamIdentity.Provider; 也参与 internal_id 的派生)。
	// 空 = Name。沿用已有数据里的键 (例如上游的 issuer 网址) 时填它。issuer 不同的两个上游不能用同一个键
	// (编号相同的两个人会登进同一个账号), 装配失败
	IdentityKey string
	// IssuerURL 上游的 issuer: https 的绝对地址 (上游就在本机时可以是 http), 不带查询串与片段, 与它发现文档里的 issuer
	// 逐字节相同。发现文档据此取得 (在后台取并定期重取, 取不到时应用照常启动, 见 OIDCProvider)
	IssuerURL    string
	ClientID     string
	ClientSecret string
	// Scopes 向上游要的范围, 里面要有 openid (没有它上游不签 id_token); 空 = openid email profile。
	// 邮箱与名字先看 id_token, 里面没有时去取上游的 /userinfo
	Scopes []string
	// Prompt 发给上游授权页的 prompt (空 = 不带)
	Prompt string
	// CookiePrefix 往返状态 cookie 名的前缀; 空 = DefaultCookiePrefix
	CookiePrefix string
	// CookiePath 往返状态 cookie 的 Path; 空 = 联邦端点的路径 (<mount>/federation/)。必须是回调路径
	// (<mount>/federation/<Name>/callback) 的前缀, 否则状态 cookie 不随回调发送, 装配失败
	CookiePath string
	// FlowTTL 一次往返的有效期 (含用户在上游选账号、过 MFA 的时间); 0 = DefaultFlowTTL
	FlowTTL time.Duration
}

// DefaultFlowTTL 一次上游往返默认的有效期。
const DefaultFlowTTL = 10 * time.Minute

// defaultScopes 没给范围时向上游要的: openid 拿 id_token; email/profile 换取邮箱与展示名。
var defaultScopes = []string{"openid", "email", "profile"}

// HostSettings 构造上游时由库补上的参数。
type HostSettings struct {
	// Issuer 本服务的 issuer; 回调地址的根
	Issuer string
	// Mount 联邦端点挂在哪个路径前缀下
	Mount string
	// CookieSecret 往返状态 cookie 的签名密钥 (经 HKDF 派生后才使用)
	CookieSecret string
	// CookieSecure 状态 cookie 是否只走 https
	CookieSecure bool
	// SafeNext 回跳目标的判据, 与联邦端点用的是同一个
	SafeNext func(next string) bool
	// Logger 日志 (带上 provider 字段); nil = 构造时的 slog.Default()
	Logger *slog.Logger
}

var errUpstreamName = errors.New("上游名只能用小写字母、数字、- 与 _, 且不能为空")

var errCookiePath = errors.New("往返状态 cookie 的 Path 不是回调路径的前缀 (cookie 不会随回调发送)")

// upstreamName 上游名的形状: 进 URL 路径, 也是日志里的 provider 字段。
var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// 上游配置写错。
var (
	// ErrUpstreamIssuer IssuerURL 不是能用的 issuer
	ErrUpstreamIssuer = errors.New("IssuerURL 要是上游发现文档里的 issuer: https 的绝对地址 (上游就在本机时可以是 http), 不带用户名、查询串与片段")
	// ErrUpstreamScopes Scopes 里没有 openid
	ErrUpstreamScopes = errors.New("Scopes 里要有 openid (没有它上游不签 id_token, 谁都登录不了); 不给就是 openid email profile")
	// ErrSharedIdentityKey 两个上游的身份键相同而 issuer 不同
	ErrSharedIdentityKey = errors.New("身份键与 issuer 不同的另一个上游相同, 两边编号相同的人会登进同一个账号: 给它们各自的 IdentityKey (空 = Name)")
)

// checkUpstreamIssuer issuer 的形状。http 只在上游就在本机时允许: 验签的公钥与 client secret 都要经这条连接。
// 错误里不带地址本身 (可能写着用户名与口令)。
func checkUpstreamIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	switch {
	case err != nil, u.Hostname() == "", u.User != nil, u.RawQuery != "", u.ForceQuery, strings.Contains(issuer, "#"):
		return ErrUpstreamIssuer
	case u.Scheme == "https", u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	default:
		return ErrUpstreamIssuer
	}
}

// isLoopbackHost 主机就是本机。
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkUpstreamScopes 空 = 用默认的 (里面有 openid)。
func checkUpstreamScopes(scopes []string) error {
	if len(scopes) == 0 || slices.Contains(strings.Fields(strings.Join(scopes, " ")), "openid") {
		return nil
	}
	return ErrUpstreamScopes
}

// identityKey 交给账号存储的身份键。
func (u OIDCUpstream) identityKey() string {
	if u.IdentityKey != "" {
		return u.IdentityKey
	}
	return u.Name
}

// Build 按说明与本服务的参数构造上游。不访问网络; 名字、issuer、范围、凭证、回调地址不合法时返回错误。
func (u OIDCUpstream) Build(host HostSettings) (*OIDCProvider, error) {
	if !upstreamName.MatchString(u.Name) {
		return nil, fmt.Errorf("%w: %q", errUpstreamName, u.Name)
	}
	scopes := u.Scopes
	if len(scopes) == 0 {
		scopes = defaultScopes
	}
	ttl := u.FlowTTL
	if ttl <= 0 {
		ttl = DefaultFlowTTL
	}
	if callback := CookiePath(host.Mount) + u.Name + "/callback"; u.CookiePath != "" && !strings.HasPrefix(callback, u.CookiePath) {
		return nil, fmt.Errorf("%w: 上游 %s 的 CookiePath %q, 回调路径 %s", errCookiePath, u.Name, u.CookiePath, callback)
	}
	return NewOIDCProvider(OIDCSettings{
		Name:         u.Name,
		IdentityKey:  u.IdentityKey,
		IssuerURL:    u.IssuerURL,
		ClientID:     u.ClientID,
		ClientSecret: u.ClientSecret,
		Scopes:       append([]string(nil), scopes...),
		Prompt:       u.Prompt,
		Issuer:       host.Issuer,
		Mount:        host.Mount,
		CookieSecret: host.CookieSecret,
		CookiePrefix: u.CookiePrefix,
		CookiePath:   u.CookiePath,
		CookieSecure: host.CookieSecure,
		FlowTTL:      ttl,
		SafeNext:     host.SafeNext,
		Logger:       host.Logger,
	})
}

// Google Google 上游的说明: 名字、issuer、范围、prompt 都是 Google 的 (与 GoogleSettings.OIDC 同一组值),
// 只要给 client 凭证。
func Google(clientID, clientSecret string) OIDCUpstream {
	return OIDCUpstream{
		Name:         googleName,
		IssuerURL:    GoogleIssuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       googleScopes(),
		Prompt:       googlePrompt,
	}
}
