package idp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/bukahou/akasha/pkg/idp/account"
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
	// Issuer 写进每张令牌的 iss, 也是各端点地址的根 (绝对地址)。以 https:// 开头时 cookie 只走 https。
	Issuer string

	// SigningKey 签令牌的私钥 (RS256)。
	SigningKey *rsa.PrivateKey
	// PublicKeys 在用公钥集 (/jwks 输出的、验签认的), 由调用方先载入第一份 (keys.OpenPublicKeys 等);
	// Run 定期刷新它。nil = 只有 SigningKey 的公钥。
	PublicKeys *keys.ActiveKeySet
	// Secret 至少 MinSecretBytes 字节: 算 pairwise sub 的密钥, 也是同意页、「已授权的应用」页凭证的
	// 密钥派生源。上游往返 cookie 的密钥由构造上游的调用方给 (akasha 给的也是它)。
	Secret string

	// Accounts 账号存储 (应用实现; 契约见 account/accounttest)
	Accounts account.Store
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

	// Upstreams 上游登录。构造时回跳目标的判据用 SafeNext, 回调地址的根用 Issuer
	// (见 federation.OIDCSettings); 名字不能重复
	Upstreams []federation.Provider

	// TTL 授权码与三种令牌的时长
	TTL op.TTLConfig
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
type SetupError struct {
	Step string
	Err  error
}

func (e *SetupError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

func setupFailed(step string, err error) error { return &SetupError{Step: step, Err: err} }

// stepConfig 配置本身不完整或不合法 (调用方写错了)。
const stepConfig = "身份内核的配置不完整"

var (
	errNoIssuer     = errors.New("Issuer 为空")
	errNoSigningKey = errors.New("SigningKey 为空")
	errShortSecret  = fmt.Errorf("Secret 至少 %d 字节", MinSecretBytes)
	errNoAccounts   = errors.New("Accounts 为空")
	errNoRecords    = errors.New("Records 为空")
	errNoClients    = errors.New("Clients 为空")
	errNilUpstream  = errors.New("Upstreams 里有 nil")
	errDupUpstream  = errors.New("Upstreams 里有重名的上游")
)

// validate 必填项与上游名不重复。
func (c *Config) validate() error {
	var errs []error
	if c.Issuer == "" {
		errs = append(errs, errNoIssuer)
	}
	if c.SigningKey == nil {
		errs = append(errs, errNoSigningKey)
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
	seen := map[string]bool{}
	for _, p := range c.Upstreams {
		if p == nil {
			errs = append(errs, errNilUpstream)
			continue
		}
		if seen[p.Name()] {
			errs = append(errs, fmt.Errorf("%w: %q", errDupUpstream, p.Name()))
		}
		seen[p.Name()] = true
	}
	return errors.Join(errs...)
}
