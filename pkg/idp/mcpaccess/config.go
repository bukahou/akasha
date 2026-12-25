package mcpaccess

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Config MCP 入口的全部输入。库不读环境变量: 值从哪来由调用方决定。
type Config struct {
	// Issuer 签发方, 只含协议与主机 (如 "https://app.example.com", 末尾不带 /)。必须是 https, 只有本机可以用 http。
	// 授权服务器的说明固定在它的 /.well-known/oauth-authorization-server
	Issuer string
	// Mount 授权、令牌、撤销三个端点的路径前缀 (如 "/connect"); 空串 = 根
	Mount string
	// Server 程序要访问的那个 MCP 地址
	Server Server
	// Secret 至少 MinSecretBytes 字节的随机值, 只给它用: 允许凭证与重用宽限的密钥由它派生 (经 HKDF)。
	// 换掉它: 正开着的允许页要重来, 已连接的不受影响
	Secret string

	// TrustedPrograms 信任哪些程序: 程序用一个网址表明自己是谁, 只认落在这些网址前缀下的 (clientmeta.ParseTrustedPrefixes)。
	// 零值 = 一个都不信
	TrustedPrograms clientmeta.TrustedPrefixes
	// Programs 可选: 固定的程序名单 (不用网址表明自己的), 排在按网址认的前面。名单里的 SkipConsent 不起作用, 照样要用户点允许
	Programs client.Directory

	// Accounts 必填: 账号现在能不能用
	Accounts Accounts
	// Records 必填: 连接的存储 (store/sqlstore 的 MCPRecords, 或自己实现)
	Records store.MCPRecords

	// RequestPage 必填: 应用的「允许 / 拒绝」页的地址。程序来连接时, 浏览器被送到这里; handle 是这次请求的句柄 (短的、URL 安全
	// 的随机串, Lifetimes.Request 之内有效), 页面拿它调 ContinueRequest。没登录就先去登录, 登录完再回到这一页
	RequestPage func(handle string) string
	// RequestFailed 可选: 请求有问题、又不能送回给程序时, 由应用画说明页; nil = 英文纯文本
	RequestFailed func(w http.ResponseWriter, r *http.Request, f *RequestFailure)

	// Lifetimes 各样东西管多久; 零值 = 默认
	Lifetimes Lifetimes

	// SourceKey 可选: 请求来自哪里 (通常是解析过的可信地址), 「去取程序的说明文件」按它限量; nil = 只按全体限量
	SourceKey func(ctx context.Context) string
	// DocumentTransport 取程序的说明文件时怎么连到对方; 零值 = 只连公网地址、用系统根证书
	DocumentTransport DocumentTransport

	// Events 事件通知 (consent.granted、consent.denied、consent.revoked、token.issued、token.code_replay_detected、
	// token.refresh_replay_detected、engine.task_panicked; 见 audit 包): 同步调用, 要尽快返回; nil = 不通知
	Events audit.Observer
	// Logger 入口里全部日志写进它; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
}

// Server 应用的 MCP 地址。
type Server struct {
	// URL 用户在程序里填的那个地址, 逐字 (大小写、末尾的 / 都算)。必须是 https, 只有本机可以用 http; 不带查询串与片段
	URL string
	// Name 给用户看的名字
	Name string
	// Scopes 有哪几种权限与各语言的说明; 空 = 不分权限, 连上了就是全部
	Scopes []resource.Scope
	// InitialScopes 程序没说要哪几种时给哪几种, 宜取最小的 (例如只有「读取」); 用到更多时程序再来问一次用户。
	// 有 Scopes 时必填; 想一次问全就都列上
	InitialScopes []string
	// AllowedOrigins 另外允许哪些网页来源直接调它 (请求头 Origin 的值, 逐字, 如 "https://inspector.example.com")。它自己的来源
	// 不用列; 不在里面的一律 403, 不管令牌对不对。不是网页的程序不带这个头, 不受影响。跨源要的响应头 (CORS) 由 Protect 加, 应用不用
	// 再加; 但 MCP 地址与签发方的几处要挂在整站的跨站防护外面 (见包说明)
	AllowedOrigins []string
}

// Accounts 应用的账号, 只有这一个问题。
//
// 编号在应用里要不重复: 两种账号 (第三方登录的、本地注册的) 分开放两张表、编号会重复时, 先变成不重复的 (例如加前缀) 再交进来,
// 否则这个人的连接会被当成那个人的。
type Accounts interface {
	// AccountUsable 这个编号的账号现在能不能用。停用的、不存在的 = false; 【查不出来】返回错误, 不要当成 false ——
	// 数据库抖一下, 就会让每个连着的程序以为账号停用了。连接、续期与每次核对都会调它
	AccountUsable(ctx context.Context, userID account.UserID) (bool, error)
}

// Lifetimes 各样东西管多久; 每一项的零值都是默认值。
type Lifetimes struct {
	// AccessToken 访问令牌, 程序每次调用带的那一张; 默认 1 小时, 1 分钟到 24 小时。断开、停用不等它到期
	AccessToken time.Duration
	// Idle 多久没用就失效 (续期算用过); 默认 30 天
	Idle time.Duration
	// Connection 点一次允许最长管多久, 一直在用也要重新点一次; 默认 90 天, 不短于 Idle
	Connection time.Duration
	// Request 从程序发起到用户点允许, 含登录的时间; 默认 10 分钟, 最长 1 小时
	Request time.Duration
	// RefreshReuse 续期的重用宽限: 刚换掉的那一张在这段时间内又来, 交回已经发过的同一组, 不当成被偷用。给「没收到响应就重试」
	// 与「几个会话同时续期」用; 默认 10 秒, 1 秒到 1 分钟
	RefreshReuse time.Duration
	// NoRefreshReuse 不要重用宽限: 同一张来两次就整组作废
	NoRefreshReuse bool
}

// DocumentTransport 见 clientmeta.Options。
type DocumentTransport struct {
	// Dial 建立连接; nil = 每次连接检查对端是公网地址
	Dial clientmeta.DialFunc
	// RootCAs 验证对方 TLS 证书的根证书; nil = 系统的
	RootCAs *x509.CertPool
}

const (
	// MinSecretBytes Config.Secret 的最小长度
	MinSecretBytes = 32

	defaultAccessToken  = time.Hour
	defaultIdle         = 30 * 24 * time.Hour
	defaultConnection   = 90 * 24 * time.Hour
	defaultRequest      = 10 * time.Minute
	defaultRefreshReuse = 10 * time.Second
	// codeTTL 授权码: 正常几秒内就兑换掉
	codeTTL = time.Minute
	// ticketTTL 允许凭证从交给应用到用户决定
	ticketTTL = 5 * time.Minute
	// minAccessToken 不短于重用宽限的上限: 宽限内交回的访问令牌不能是快到期的
	minAccessToken = op.MaxRefreshReuseGrace
	maxRequest     = time.Hour
	// maxMountBytes 停车的请求 (Mount + 路径 + 查询串) 要放得进 store.MaxParkedRequestBytes
	maxMountBytes = store.MaxParkedRequestBytes - op.MaxAuthorizeQueryLength - 256
)

var (
	errIssuer        = errors.New("Issuer 必须是只含协议与主机的 https 地址, 末尾不带 / (只有本机可以用 http)")
	errMount         = fmt.Errorf("Mount 必须为空, 或以 / 开头、不以 / 结尾、不超过 %d 字节的路径 (只含字母、数字与 -._~/), 且不在 /.well-known 下", maxMountBytes)
	errShortSecret   = fmt.Errorf("Secret 至少 %d 字节", MinSecretBytes)
	errNoAccounts    = errors.New("Accounts 为空")
	errNoRecords     = errors.New("Records 为空")
	errNoRequestPage = errors.New("RequestPage 必填 (应用的「允许 / 拒绝」页)")
	errInitialScopes = errors.New("Server.InitialScopes 必填 (第一次连接给哪几种权限; 只在没有 Scopes 时可以空)")
	errAllowedOrigin = errors.New("Server.AllowedOrigins 要写成浏览器发来的样子: 小写的协议与主机, 默认端口不写, 末尾不带 /")
	errLifetimes     = errors.New("Lifetimes 不合法")
)

// validate 必填项与形状 (Server 的地址、名字与权限由 resource 核对)。
func (c *Config) validate() error {
	var errs []error
	check := func(ok bool, err error) {
		if !ok {
			errs = append(errs, err)
		}
	}
	check(validIssuer(c.Issuer), errIssuer)
	check(federation.ValidMount(c.Mount) && len(c.Mount) <= maxMountBytes, errMount)
	check(len(c.Secret) >= MinSecretBytes, errShortSecret)
	check(c.Accounts != nil, errNoAccounts)
	check(c.Records != nil, errNoRecords)
	check(c.RequestPage != nil, errNoRequestPage)
	check(len(c.Server.Scopes) == 0 || len(c.Server.InitialScopes) > 0, errInitialScopes)
	for _, origin := range c.Server.AllowedOrigins {
		check(validOrigin(origin), fmt.Errorf("%w: %q", errAllowedOrigin, origin))
	}
	return errors.Join(append(errs, c.Lifetimes.validate())...)
}

func validIssuer(issuer string) bool {
	if federation.CheckOrigin(issuer) != nil || strings.HasSuffix(issuer, "/") {
		return false
	}
	u, err := url.Parse(issuer)
	return err == nil && u.User == nil && (u.Scheme == "https" || client.IsLocalRedirect(issuer))
}

func (l Lifetimes) withDefaults() Lifetimes {
	for _, item := range []struct {
		value *time.Duration
		def   time.Duration
	}{
		{&l.AccessToken, defaultAccessToken}, {&l.Idle, defaultIdle}, {&l.Connection, defaultConnection},
		{&l.Request, defaultRequest}, {&l.RefreshReuse, defaultRefreshReuse},
	} {
		if *item.value == 0 {
			*item.value = item.def
		}
	}
	if l.NoRefreshReuse {
		l.RefreshReuse = 0
	}
	return l
}

func (l Lifetimes) validate() error {
	reuseGiven := l.RefreshReuse != 0
	d := l.withDefaults()
	switch {
	case d.AccessToken < minAccessToken || d.AccessToken > op.MaxAccessTokenTTL:
		return fmt.Errorf("%w: AccessToken 是 %s, 要在 %s 到 %s 之间", errLifetimes, d.AccessToken, minAccessToken, op.MaxAccessTokenTTL)
	case d.Idle < d.AccessToken:
		return fmt.Errorf("%w: Idle (%s) 短于 AccessToken (%s)", errLifetimes, d.Idle, d.AccessToken)
	case d.Connection < d.Idle:
		return fmt.Errorf("%w: Connection (%s) 短于 Idle (%s)", errLifetimes, d.Connection, d.Idle)
	case d.Request < time.Minute || d.Request > maxRequest:
		return fmt.Errorf("%w: Request 是 %s, 要在 1 分钟到 %s 之间", errLifetimes, d.Request, maxRequest)
	case l.NoRefreshReuse && reuseGiven:
		return fmt.Errorf("%w: NoRefreshReuse 与 RefreshReuse 不能同时给", errLifetimes)
	}
	if err := op.CheckRefreshReuseGrace(d.RefreshReuse); err != nil {
		return fmt.Errorf("%w: RefreshReuse: %w", errLifetimes, err)
	}
	return nil
}
