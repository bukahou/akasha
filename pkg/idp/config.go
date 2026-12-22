package idp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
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
	// Issuer 写进每张令牌的 iss, 也是各端点地址的根 (绝对地址, 不带路径)。以 https:// 开头时 cookie 只走 https
	// (见 IssuerIsHTTPS)。
	Issuer string
	// Mount 库的端点整体挂在哪个路径前缀下, 如 "/oauth" (以 / 开头、不以 / 结尾)。空串 = 根。
	// 两份发现文档固定在根的 /.well-known/ 下, 不随它变 (issuer 不带路径); 发现文档里的各端点地址、
	// 给上游登记的回调地址、往返 cookie 的 Path 都带上它。
	// 非空时只能与 SignIn 的内置形一起用: 库的托管页 (登录页、同意页、「已授权的应用」页、说明页、
	// 隐私页) 只挂在根下
	//
	// Deprecated: 内置签发形 (应用自己给别的应用签令牌) 不再提供, 签发只在 akasha 服务 (托管形)。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	Mount string

	// SigningKey 签令牌的私钥 (RS256)。
	SigningKey *rsa.PrivateKey
	// PublicKeys 在用公钥集 (/jwks 输出的、验签认的), 由调用方先载入第一份 (keys.OpenPublicKeys 等);
	// Run 定期刷新它。nil = 只有 SigningKey 的公钥。
	PublicKeys *keys.ActiveKeySet
	// Secret 至少 MinSecretBytes 字节: 算 pairwise sub 的密钥, 也是库里各种凭证密钥的派生源 (经 HKDF,
	// 各用途一把): 上游往返的状态 cookie、托管形的同意页与「已授权的应用」页凭证、内置形的请求句柄与同意凭证、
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

	// —— 内置形里与账号有关的入口 (托管形不用, 给了装配失败) ——

	// Identities 一个账号的上游身份关联 (列出、加、删): 绑定 (SignIn.AfterLink)、解绑 (Engine.UnlinkUpstream)、列出
	// (Engine.LinkedUpstreams) 要它, 注销时撤销上游授权也要知道绑了哪些。Accounts 的实现常常一并实现它
	// (account.MemoryStore 就是)。nil = 这几个入口回 ErrNotConfigured
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	// 应用里第三方账号与本地账号不互通, 不提供绑定: 第三方登录用 pkg/idp/sociallogin, 本地注册用 pkg/idp/localaccount。
	Identities account.IdentityLinker
	// Tombstones 注销留下的稳定键 (只存摘要; store.Memory 与 sqlstore.Records 实现): 经上游建号时派生的稳定键在里面
	// 就改用随机值, 新账号不会拿到已注销账号的 sub。开注销 (Deletion.Eraser) 时必填
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	// 应用的第三方账号改用 sociallogin.SocialLogin 的 DeleteAccount / AdminDeleteAccount 注销, 本地账号用 localaccount 的 Deletion.Delete / Admin.DeleteAccount。
	Tombstones account.StableKeyTombstones
	// Deletion 注销 (Engine.DeleteAccount、AdminDeleteAccount); 零值 = 不开
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	// 应用的第三方账号改用 sociallogin.SocialLogin 的 DeleteAccount / AdminDeleteAccount 注销, 本地账号用 localaccount 的 Deletion.Delete / Admin.DeleteAccount。
	Deletion DeletionConfig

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
	// 回调地址由 Issuer 与 Mount 推出, 往返 cookie 的密钥由 Secret 派生、Secure 跟着 Issuer, 回跳目标的
	// 判据与库的相同。不访问网络 —— 发现文档由 Run 在后台取, 取不到时这个上游暂不可用, 其余照常。
	// 名字不能重复; 可以为空
	Upstreams []federation.OIDCUpstream
	// SignIn 授权请求停车之后怎么确认是谁; 零值 = 每次去上游, 回来后库自己续跑 (见 SignIn)
	//
	// Deprecated: 内置签发形 (应用自己给别的应用签令牌) 不再提供, 签发只在 akasha 服务 (托管形)。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	SignIn SignIn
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

// SignIn 授权请求停车之后怎么确认是谁。
//
// 零值 (托管形): 把人送去库的登录页, 每次都去上游登录; 上游回来后库自己续跑授权请求, 不保留登录状态。
//
// 内置形 (ResumeURL 非 nil): 应用有自己的账号与登录状态。库把停车的请求交给应用的页面 (ResumeURL);
// 应用确认是谁之后调 Engine.ContinueAuthorize, 要问同意时由应用自己画, 用户决定后调 ApproveConsent /
// DenyConsent。上游登录只是应用登录的一种方式: 成功后交给 AfterUpstream (应用建自己的会话再回 next)。
// 库的登录页与同意页不挂。
//
// Deprecated: 内置签发形 (应用自己给别的应用签令牌) 不再提供, 签发只在 akasha 服务 (托管形)。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type SignIn struct {
	// ResumeURL 停车的授权请求交给应用的哪个页面: next 是库签过名的请求句柄 (URL 安全的字符串),
	// 原样交回 ContinueAuthorize。返回值是 302 的目标 (通常是本站路径, 把 next 放进查询串)
	ResumeURL func(next string) string
	// RequestTTL 句柄交出去之后多久内有效; 0 = DefaultRequestTTL
	RequestTTL time.Duration
	// AfterUpstream 上游登录成功、账号可用之后: 应用建自己的登录会话, 再把浏览器送回 next
	// (发起上游登录时带的、过了 SafeNext 的地址; 没有时为空串)。有上游时必填
	AfterUpstream func(w http.ResponseWriter, r *http.Request, user *account.User, next string)
	// UpstreamFailed 上游登录没成功时由应用显示 (原因码见 federation.Reason*); nil = 库的提示页
	UpstreamFailed func(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure)
	// SafeNext 发起上游登录时带的 next 能不能去; nil = 只认本站路径 (rp.DefaultSafeNext: 以单个 / 开头、
	// 没有 scheme 与主机、不含控制字符与反斜杠)
	SafeNext func(next string) bool
	// SessionUser 带意图的上游往返 (BeginLink、BeginReauth) 回来时, 这个浏览器现在登录的是应用的哪个用户 (读应用自己的
	// 会话); 没登录 ok = false。回调用它核对就是发起往返的那个用户 (发起时种下的状态里只有它的签名)。
	// 给了 AfterLink 或 AfterReauth 时必填
	SessionUser func(r *http.Request) (userID account.UserID, ok bool)
	// AfterLink 给了 = 开绑定 (Engine.BeginLink; 还要 Config.Identities)。绑定往返成功之后调, 应用把浏览器送回 res.Next。
	// 失败的 (已属别的账号、会话对不上、账号停用……) 交给 UpstreamFailed, Intent 是 federation.IntentLink
	AfterLink func(w http.ResponseWriter, r *http.Request, res LinkResult)
	// AfterReauth 给了 = 开上游再认证 (Engine.BeginReauth)。回来的上游身份确认属于这个账号之后调: 应用自己记下再认证的
	// 时刻 (res.At)
	AfterReauth func(w http.ResponseWriter, r *http.Request, res ReauthResult)
	// ReauthWindow 绑定、解绑、注销要的近期认证: 交来的 Authenticated.At 到现在不超过它; 0 = DefaultReauthWindow
	ReauthWindow time.Duration

	// EndSession 可选: RP 发起的登出 (/end_session) 合规时, 让应用结束自己的登录会话。nil = 不调 (库只按规范
	// 把人送回 RP 或显示已登出页, 应用的会话不受影响)。
	//
	// 只在请求合规时调: 表单读得出、参数不重复、给了 id_token_hint 就必须是本服务签的 id_token 且与 client_id
	// 一致; 带了 post_logout_redirect_uri 时客户端认得出、地址在它的白名单里。在库写响应之前调;
	// w 只收 Set-Cookie (例如清掉应用的会话 cookie), 别的响应头、状态码与正文都被丢掉 —— 回跳与否由库决定。
	// 返回错误或 panic 时登出流程照常完成, 库记日志与 session.ended 事件 (Reason hook_failed)。
	//
	// ⚠️ 任何网页都能让浏览器打开 /end_session (GET)。s.UserID 为空 (没有可信的 id_token_hint) 时, 直接结束
	// 当前会话等于允许跨站让用户登出; 建议只在 s.UserID 与当前会话的用户相同时结束, 否则让用户确认。
	EndSession func(w http.ResponseWriter, r *http.Request, s EndSessionRequest) error
}

// EndSessionRequest 一次合规的 RP 发起的登出。
//
// Deprecated: 内置签发形 (应用自己给别的应用签令牌) 不再提供, 签发只在 akasha 服务 (托管形)。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
type EndSessionRequest struct {
	// UserID 经 id_token_hint 认出的用户 (本服务签的 id_token, 不看过期; 它的 sub 按 aud 反查 pairwise 映射);
	// 没给 hint、映射里没有时为空
	UserID account.UserID
	// ClientID 发起登出的客户端 (client_id 参数, 或 hint 的 aud); 认不出为空
	ClientID string
}

// DefaultRequestTTL 停车的请求句柄交给应用之后默认的有效期 (含用户在应用里登录的时间)。
//
// Deprecated: 内置签发形 (应用自己给别的应用签令牌) 不再提供, 签发只在 akasha 服务 (托管形)。
// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
const DefaultRequestTTL = 10 * time.Minute

// embedded 内置形。
func (s SignIn) embedded() bool { return s.ResumeURL != nil }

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
	errNoIssuer           = errors.New("Issuer 为空")
	errIssuerHasPath      = errors.New("Issuer 必须是不带路径、查询串与片段的绝对地址 (路径前缀用 Mount)")
	errIssuerScheme       = errors.New("Issuer 必须以小写的 https:// 开头 (本机测试可用 http://): 令牌的 iss 下游逐字比对, 大小写不同就是另一个 issuer")
	errBadTTL             = errors.New("TTL 的五项 (IDToken、AccessToken、Refresh、AuthCode、RefreshMaxLifetime) 都必须大于 0")
	errWeakSigningKey     = errors.New("SigningKey 的模长不足 keys.SigningKeyBits (2048) 位")
	errBadMount           = errors.New("Mount 必须为空, 或以 / 开头、不以 / 结尾的路径 (只含字母、数字与 -._~/), 且不在 /.well-known 下")
	errMountNeedsSignIn   = errors.New("Mount 非空时只能用内置形 (SignIn.ResumeURL): 库的托管页只挂在根下")
	errNoSigningKey       = errors.New("SigningKey 为空")
	errShortSecret        = fmt.Errorf("Secret 至少 %d 字节", MinSecretBytes)
	errNoAccounts         = errors.New("Accounts 为空")
	errNoRecords          = errors.New("Records 为空")
	errNoClients          = errors.New("Clients 为空")
	errDupUpstream        = errors.New("Upstreams 里有重名的上游")
	errSignInHostedOnly   = errors.New("SignIn 的 RequestTTL、AfterUpstream、UpstreamFailed、SafeNext、EndSession、SessionUser、AfterLink、AfterReauth、ReauthWindow 只在内置形 (ResumeURL 非 nil) 时有意义")
	errAccountsHostedOnly = errors.New("Identities、Tombstones、Deletion 只在内置形有意义 (托管形没有这些入口)")
	errIntentHooks        = errors.New("SignIn.AfterLink 或 AfterReauth 要 SessionUser (回来时核对是同一个用户) 与 UpstreamFailed (失败由应用说明)")
	errLinkIdentities     = errors.New("SignIn.AfterLink 要 Config.Identities (写上游身份关联)")
	errDeletionParts      = errors.New("Deletion.Eraser 要 Deletion.Grants (清协议状态) 与 Config.Tombstones (留下稳定键)")
	errNegativeWindow     = errors.New("SignIn.ReauthWindow 不能为负")
	errNoAfterUpstream    = errors.New("内置形有上游时 SignIn.AfterUpstream 必填")
	errRefreshReuseGrace  = fmt.Errorf("RefreshReuseGrace 要么是 0 (不开), 要么在 1 秒到 %v 之间", op.MaxRefreshReuseGrace)
	errNegativeRequestTTL = errors.New("SignIn.RequestTTL 不能为负")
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
	if c.Mount != "" {
		if !federation.ValidMount(c.Mount) {
			errs = append(errs, errBadMount)
		} else if !c.SignIn.embedded() {
			errs = append(errs, errMountNeedsSignIn)
		}
	}
	if c.SignIn.RequestTTL < 0 {
		errs = append(errs, errNegativeRequestTTL)
	}
	if !c.SignIn.embedded() && (c.SignIn.RequestTTL != 0 || c.SignIn.AfterUpstream != nil ||
		c.SignIn.UpstreamFailed != nil || c.SignIn.SafeNext != nil || c.SignIn.EndSession != nil ||
		c.SignIn.SessionUser != nil || c.SignIn.AfterLink != nil || c.SignIn.AfterReauth != nil || c.SignIn.ReauthWindow != 0) {
		errs = append(errs, errSignInHostedOnly)
	}
	errs = append(errs, c.validateAccountSide()...)
	if c.SignIn.embedded() && len(c.Upstreams) > 0 && c.SignIn.AfterUpstream == nil {
		errs = append(errs, errNoAfterUpstream)
	}
	if c.SigningKey == nil {
		errs = append(errs, errNoSigningKey)
	} else if c.SigningKey.N == nil || c.SigningKey.N.BitLen() < keys.SigningKeyBits {
		errs = append(errs, errWeakSigningKey)
	}
	if t := c.TTL; t.IDToken <= 0 || t.AccessToken <= 0 || t.Refresh <= 0 || t.AuthCode <= 0 || t.RefreshMaxLifetime <= 0 {
		errs = append(errs, errBadTTL)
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

// validateAccountSide 绑定、上游再认证、注销这几样配置是否配齐。
func (c *Config) validateAccountSide() []error {
	var errs []error
	if !c.SignIn.embedded() {
		if c.Identities != nil || c.Tombstones != nil || c.Deletion.configured() {
			errs = append(errs, errAccountsHostedOnly)
		}
		return errs
	}
	s := c.SignIn
	if s.ReauthWindow < 0 {
		errs = append(errs, errNegativeWindow)
	}
	if (s.AfterLink != nil || s.AfterReauth != nil) && (s.SessionUser == nil || s.UpstreamFailed == nil) {
		errs = append(errs, errIntentHooks)
	}
	if s.AfterLink != nil && c.Identities == nil {
		errs = append(errs, errLinkIdentities)
	}
	if c.Deletion.Eraser != nil && (c.Deletion.Grants == nil || c.Tombstones == nil) {
		errs = append(errs, errDeletionParts)
	}
	return errs
}
