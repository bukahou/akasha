package idp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// Config 装配一个身份内核要的全部东西。库不读环境变量: 值从哪来 (环境变量、文件、数据库) 由调用方决定。
type Config struct {
	// Issuer 写进每张令牌的 iss, 也是各端点地址的根 (绝对地址, 不带路径; 端点与页面都挂在根下)。以 https:// 开头时 cookie 只走 https
	// (见 IssuerIsHTTPS)。
	Issuer string

	// SigningKey 签令牌的私钥 (RS256)。
	SigningKey *rsa.PrivateKey
	// PublicKeys 在用公钥集 (/jwks 输出的、验签认的), 由调用方先载入第一份 (keys.OpenPublicKeys 等);
	// Run 定期刷新它。nil = 只有 SigningKey 的公钥。
	PublicKeys *keys.ActiveKeySet
	// Secret 至少 MinSecretBytes 字节: 算 pairwise sub 的密钥, 也是库里各种凭证密钥的派生源 (经 HKDF,
	// 各用途一把): 上游往返的状态 cookie、同意页与「已授权的应用」页的凭证、
	// 开着续期重用宽限时的下一张 refresh。
	// 丢了 = 每个客户端看到的 sub 全变 (无法恢复), 与签名私钥同级保管
	Secret string

	// Accounts 账号存储 (应用实现; 契约见 account/accounttest)
	Accounts account.Store
	// AccountPolicy 账号策略: 用户名怎么起、新的上游身份准不准建号、登录成功的通知 (见 account.Policy);
	// 零值 = 默认做法
	AccountPolicy account.Policy
	// Records 协议状态的存储 (应用实现; 契约见 store/storetest 与 op/optest)
	Records store.Records

	// Clients 固定的客户端名单
	Clients client.Directory
	// TrustedClientURLPrefixes 按网址认客户端时信任的前缀 (由 clientmeta.ParseTrustedPrefixes 从字符串解析,
	// 写错的返回错误); 零值 = 功能关着
	TrustedClientURLPrefixes clientmeta.TrustedPrefixes
	// ClientMetadataTransport 取客户端说明文档时怎么连到对方; 零值 = 只连公网地址、用系统根证书
	ClientMetadataTransport ClientMetadataTransport
	// Resources 能给哪些应用接口签访问令牌; nil = 一个都没有
	Resources *resource.Registry

	// Upstreams 上游登录的说明 (见 federation.OIDCUpstream; Google 用 federation.Google)。上游由库构造:
	// 回调地址由 Issuer 推出, 往返 cookie 的密钥由 Secret 派生、Secure 跟着 Issuer, 回跳目标的
	// 判据与库的相同。不访问网络 —— 发现文档由 Run 在后台取, 取不到时这个上游暂不可用, 其余照常。
	// 名字不能重复; 可以为空
	Upstreams []federation.OIDCUpstream
	// Events 事件通知 (上游登录、同意、签发令牌; 见 audit 包): 同步调用, 要尽快返回; nil = 不通知
	Events audit.Observer

	// TTL 授权码与三种令牌的时长
	TTL op.TTLConfig
	// RefreshReuseGrace 续期的重用宽限: 刚换掉的那一张 refresh 在这段时间内又来, 交回已经发过的同一张 (另签访问令牌),
	// 不当重放。给「没收到响应就重试」与「几个请求同时拿同一张来续」用; 下一张被用过、过了这段时间, 照旧是重放
	// (作废整组, 用户重新授权)。0 = 不开 (默认); 开着时 1 秒到 op.MaxRefreshReuseGrace, 建议 10 秒上下: 这段时间里
	// 偷到旧令牌的人来续不会当场被发现, 要到其中一方下一次续期时才发现。时刻存成整秒, 实际最多短一秒
	RefreshReuseGrace time.Duration
	// ClientLimiter /token、/revoke 按 client_id 限流; nil = 不限
	ClientLimiter ratelimit.Limiter
	// SourceKey 这次请求的来源, 给「取客户端说明文档」按来源限量用; nil = 只按全体限量
	SourceKey func(context.Context) string
	// MaxSourceKeys 按来源计数的表最多记多少个来源; 0 = 10000。满了丢掉最久没用的来源 (不拒绝新来源)
	MaxSourceKeys int

	// DefaultLocale 都认不出时页面用的语言 (i18n 支持的语言之一)
	DefaultLocale string
	// Operator 部署者名称与联系邮箱 (页面上显示; 可空)
	Operator i18n.Operator
	// Logger 库里全部日志写进它; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
}

// MinSecretBytes Config.Secret 的最小长度: HMAC-SHA256 的密钥至少与输出等长才不削弱它。
const MinSecretBytes = 32

// ClientMetadataTransport 取客户端说明文档时怎么连到对方 (见 clientmeta.Options)。
type ClientMetadataTransport struct {
	// Dial 建立连接; nil = 每次连接检查对端是公网地址
	Dial clientmeta.DialFunc
	// RootCAs 验证对方 TLS 证书的根证书; nil = 系统的
	RootCAs *x509.CertPool
}

// SetupError NewEngine 的某一步失败。Step 说明是哪一步 (给人看的短句), Err 是原因。
// 构造某个上游失败时 Upstream 是它的名字。
type SetupError struct {
	Step     string
	Upstream string
	Err      error
}

func (e *SetupError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

func setupFailed(step string, err error) error { return &SetupError{Step: step, Err: err} }

// stepConfig 配置本身不完整或不合法 (调用方写错了)。
const stepConfig = "身份内核的配置不完整"

var (
	errNoIssuer          = errors.New("Issuer 为空")
	errIssuerHasPath     = errors.New("Issuer 必须是不带路径、查询串与片段的绝对地址")
	errIssuerScheme      = errors.New("Issuer 必须以小写的 https:// 开头 (本机测试可用 http://): 令牌的 iss 下游逐字比对, 大小写不同就是另一个 issuer")
	errBadTTL            = errors.New("TTL 不合法")
	errWeakSigningKey    = errors.New("SigningKey 的模长不足 keys.SigningKeyBits (2048) 位")
	errNoSigningKey      = errors.New("SigningKey 为空")
	errShortSecret       = fmt.Errorf("Secret 至少 %d 字节", MinSecretBytes)
	errNoAccounts        = errors.New("Accounts 为空")
	errNoRecords         = errors.New("Records 为空")
	errNoClients         = errors.New("Clients 为空")
	errDupUpstream       = errors.New("Upstreams 里有重名的上游")
	errRefreshReuseGrace = fmt.Errorf("RefreshReuseGrace 要么是 0 (不开), 要么在 1 秒到 %v 之间", op.MaxRefreshReuseGrace)
)

// validate 必填项与上游名不重复。
func (c *Config) validate() error {
	var errs []error
	if c.Issuer == "" {
		errs = append(errs, errNoIssuer)
	} else if err := federation.CheckOrigin(c.Issuer); errors.Is(err, federation.ErrOriginScheme) {
		errs = append(errs, errIssuerScheme)
	} else if err != nil {
		errs = append(errs, errIssuerHasPath)
	}
	if c.SigningKey == nil {
		errs = append(errs, errNoSigningKey)
	} else if c.SigningKey.N == nil || c.SigningKey.N.BitLen() < keys.SigningKeyBits {
		errs = append(errs, errWeakSigningKey)
	}
	if err := c.TTL.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("%w: %w", errBadTTL, err))
	}
	if op.CheckRefreshReuseGrace(c.RefreshReuseGrace) != nil {
		errs = append(errs, errRefreshReuseGrace)
	}
	if len(c.Secret) < MinSecretBytes {
		errs = append(errs, errShortSecret)
	}
	if c.Accounts == nil {
		errs = append(errs, errNoAccounts)
	}
	if c.Records == nil {
		errs = append(errs, errNoRecords)
	}
	if c.Clients == nil {
		errs = append(errs, errNoClients)
	}
	for _, name := range federation.DuplicateUpstreamNames(c.Upstreams) {
		errs = append(errs, fmt.Errorf("%w: %q", errDupUpstream, name))
	}
	return errors.Join(errs...)
}
