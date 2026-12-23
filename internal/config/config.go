// Package config 全量环境变量配置 (caarlos0/env)。
//
// 值的来源: 本地 = 环境变量 (见 .env.example); 生产 = K8s ConfigMap + Secret。
// 纪律: 凡是凭证类 (DSN 含密码) 一律 required 无默认值 —— 本仓公开,
// 任何"图方便"的默认凭证都会随源码泄漏, 且默认值容易在生产被忘记覆盖。
//
// required 只判断变量【在不在】; 变量在但值为空 (例如 source 了一份空模板)
// 要靠 notEmpty 拦。两者一起写, 缺失与为空各报各的错。只有空白字符的值
// notEmpty 拦不住, 由 validateNotBlank 补上。
package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/caarlos0/env/v11"
)

type Config struct {
	// ---- 服务 ----
	Addr string `env:"AKASHA_ADDR" envDefault:":9100"`
	// Issuer 写进每张 JWT 的 iss, 也是 discovery 文档的根。
	// 协议层身份: 一旦上线不可更改 (改 = 全体已签发 token 作废)。
	// 无默认值: 带着一个本地地址启动的生产实例, 签出的每张令牌下游都不认。
	// 格式见 validateIssuer。
	Issuer string `env:"AKASHA_ISSUER,required,notEmpty"`

	// ---- 存储 ----
	Database

	// ClientsFile RP 注册表 yaml 路径 (K8s 经 Secret 挂载, 本地开发指向自己的文件)。
	// 无默认值: clients 是登录的第一道门, 忘配时启动即炸优于"默默加载了空表"。
	ClientsFile string `env:"AKASHA_CLIENTS_FILE,required,notEmpty"`
	// ResourcesFile 资源登记 yaml 路径: 可以给哪些应用接口签访问令牌 (RFC 8707)。
	// 可选: 不配 = 一个资源都没有, 带 resource 的授权请求一律 invalid_target, 登录不受影响。
	ResourcesFile string `env:"AKASHA_RESOURCES_FILE"`
	// ClientMetadataPrefixes 按网址认客户端的可信前缀 (逗号分隔): client_id 是落在这些前缀下的
	// https 网址时, 去那里取客户端的说明文档来认识它。可选: 不配 = 不按网址认 (功能关着)。
	// 取值由 clientmeta 判定, 写错拒绝启动。
	ClientMetadataPrefixes []string `env:"AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES" envSeparator:","`

	// ---- 页面 ----
	// DefaultLocale 页面语言都认不出时 (请求没带 ui_locales, 浏览器语言也不在支持之列)
	// 用的语言, BCP 47 标签。取值由 i18n 判定 (支持哪些语言它才知道), 写错拒绝启动。
	DefaultLocale string `env:"AKASHA_DEFAULT_LOCALE" envDefault:"en"`
	// OperatorName 部署者的名称, 显示在登录页、说明页与隐私页上。可选、无默认值:
	// 不配 = 页面用不指名的说法。配了就不能只有空白, 也不能含控制字符。
	OperatorName string `env:"AKASHA_OPERATOR_NAME"`
	// OperatorContactEmail 隐私页上「查询、更正、删除账号信息请发邮件至」的地址。可选、无默认值:
	// 不配 = 隐私页不显示这一句。配了就必须正好是一个邮箱地址 (不带显示名), 写错拒绝启动。
	OperatorContactEmail string `env:"AKASHA_OPERATOR_CONTACT_EMAIL"`

	// ---- 签名 ----
	Signing

	// PairwiseSalt pairwise sub 计算的密钥 (HMAC key), 也是联邦 cookie 密钥的派生源。
	//
	// 无默认值且必填非空, 至少 minPairwiseSaltBytes 字节 —— 它比 RSA 私钥更不能丢:
	// 私钥丢了重签一把即可 (旧 token 自然过期); 这个盐丢了或换了, 所有下游算出的
	// sub 全变, 每个应用里的用户关联【永久失效且无法重算】, 只能让全体用户重新绑定。
	// 所以太短或为空的盐只能在第一次启动前拦下, 上线之后就换不掉了。
	// 生成: openssl rand -hex 32
	PairwiseSalt string `env:"AKASHA_PAIRWISE_SALT,required,notEmpty"`

	// ---- 上游联邦 (Google) ----
	// 凭证类, 无默认值。生产忘配时启动即炸, 优于"起来了但没人能登录"。
	GoogleClientID     string `env:"AKASHA_GOOGLE_CLIENT_ID,required,notEmpty"`
	GoogleClientSecret string `env:"AKASHA_GOOGLE_CLIENT_SECRET,required,notEmpty"`
	// FederationTTL 一次联邦往返的有效期 (含用户在上游输密码/过 MFA 的时间)。
	// 太短会让慢吞吞的用户白跑一趟, 太长则拉大 CSRF 攻击窗口。取值范围见 minFederationTTL、maxFederationTTL。
	FederationTTL time.Duration `env:"AKASHA_FEDERATION_TTL" envDefault:"10m"`

	// ※ 联邦状态 cookie 的 Secure 不单独配置, 由 issuer 推出 (见 idp.IssuerIsHTTPS)。

	// ---- TTL ----
	IDTokenTTL     time.Duration `env:"AKASHA_ID_TOKEN_TTL"     envDefault:"10m"`
	AccessTokenTTL time.Duration `env:"AKASHA_ACCESS_TOKEN_TTL" envDefault:"1h"`
	RefreshTTL     time.Duration `env:"AKASHA_REFRESH_TTL"      envDefault:"720h"` // 30d 滚动
	// RefreshMaxLifetime 一条 refresh 链的总寿命, 从第一次签发算起; 到期后刷新被拒,
	// 要重新登录。滚动续期只续单张的有效期, 不续这条链。
	RefreshMaxLifetime time.Duration `env:"AKASHA_REFRESH_MAX_LIFETIME" envDefault:"2160h"` // 90d
	// RefreshReuseGrace 续期的重用宽限: 刚换掉的那一张 refresh 在这段时间内又来, 交回已经发过的同一张,
	// 不当重放。0 = 不开; 取值范围由身份内核定 (op.CheckRefreshReuseGrace), 启动前核对。
	RefreshReuseGrace time.Duration `env:"AKASHA_REFRESH_REUSE_GRACE" envDefault:"0s"`
	// ※ 没有会话 TTL —— akasha 不保留登录态, 每次 authorize 都重新走一遍上游认证。
	AuthCodeTTL time.Duration `env:"AKASHA_AUTH_CODE_TTL"    envDefault:"60s"` // 一次性提货券, 短命是安全属性

	// ---- 限流与来源地址 ----
	RateLimit
	Proxy
}

// RateLimit 应用内限流的阈值。每一类两项: 每秒平均放行数 (可以是小数) 与突发上限
// (短时间内一次能用掉的上限)。取值由 ratelimit.Rule 判定, 写错拒绝启动。
//
// 每个实例各算各的 (见 ratelimit 包): 整体放行量是这里的数乘以实例数。
// 默认值放得很宽, 只挡明显的刷量, 不挡正常的刷新与登录; 按自己的流量收紧。
// 各类端点的划分见 server.SourceLimits。
type RateLimit struct {
	// RateLimitEnabled 整体开关。关掉后按来源地址与按 client_id 的限流都不做。
	RateLimitEnabled bool `env:"AKASHA_RATE_LIMIT_ENABLED" envDefault:"true"`
	// RateLimitMaxKeys 每一类限流表最多记多少个来源地址 (或 client_id); 满了丢掉最久没用的
	RateLimitMaxKeys int `env:"AKASHA_RATE_LIMIT_MAX_KEYS" envDefault:"10000"`

	// /token 与 /revoke, 每个来源地址。正常流量来自应用后端: 一个后端替它的全部用户换令牌
	TokenRate  float64 `env:"AKASHA_RATE_LIMIT_TOKEN_RATE"  envDefault:"20"`
	TokenBurst int     `env:"AKASHA_RATE_LIMIT_TOKEN_BURST" envDefault:"200"`
	// /token 与 /revoke, 每个 client_id (所有来源合计), 在核对 client_secret 之前
	ClientRate  float64 `env:"AKASHA_RATE_LIMIT_CLIENT_RATE"  envDefault:"20"`
	ClientBurst int     `env:"AKASHA_RATE_LIMIT_CLIENT_BURST" envDefault:"200"`
	// /userinfo, 每个来源地址
	UserinfoRate  float64 `env:"AKASHA_RATE_LIMIT_USERINFO_RATE"  envDefault:"20"`
	UserinfoBurst int     `env:"AKASHA_RATE_LIMIT_USERINFO_BURST" envDefault:"200"`
	// /jwks 与发现文档, 每个来源地址
	PublicRate  float64 `env:"AKASHA_RATE_LIMIT_PUBLIC_RATE"  envDefault:"50"`
	PublicBurst int     `env:"AKASHA_RATE_LIMIT_PUBLIC_BURST" envDefault:"500"`
	// 其余 (浏览器走的登录、同意、账号页等), 每个来源地址
	BrowserRate  float64 `env:"AKASHA_RATE_LIMIT_BROWSER_RATE"  envDefault:"10"`
	BrowserBurst int     `env:"AKASHA_RATE_LIMIT_BROWSER_BURST" envDefault:"100"`
}

// Proxy 部署在反向代理后面时来源地址怎么取 (规则见 server.TrustedProxy)。
// 两项都配了才读请求头; 只配一项拒绝启动。都不配 = 来源地址就是连接的对端地址。
type Proxy struct {
	// ProxyHeader 代理把来源地址写在哪个请求头 (如 X-Forwarded-For、X-Real-IP)
	ProxyHeader string `env:"AKASHA_TRUSTED_PROXY_HEADER"`
	// ProxyNetworks 代理所在的网段 (CIDR, 逗号分隔): 只有对端属于这些网段时才读请求头
	ProxyNetworks []string `env:"AKASHA_TRUSTED_PROXY_NETWORKS" envSeparator:","`
}

// Signing 签名私钥与在用公钥集 (/jwks 输出、本服务验签认的) 的配置。
// 公钥比对子命令只读这一组与 Database, 不要求其余配置。
type Signing struct {
	// SigningKeyPath RSA 私钥 PEM (永不入库/入 git)
	SigningKeyPath string `env:"AKASHA_SIGNING_KEY_PATH" envDefault:"./signing-key.pem"`
	// PublicKeySource 在用公钥集以哪里为准: database (signing_keys 表, 默认) / compare
	// (仍以数据库为准, 另与挂载的公钥集比对, 不一致只记告警) / mounted (只认挂载的:
	// 当前私钥推出的公钥 + 附加公钥文件)。取值由 keys.ParseKeySetSource 判定, 写错拒绝启动。
	PublicKeySource string `env:"AKASHA_PUBLIC_KEY_SOURCE" envDefault:"database"`
	// AdditionalPublicKeysFile 附加公钥文件: 除当前私钥的公钥之外, 还要公布并认可的公钥
	// (轮换后的上一把, 或预先公布的下一把); 零到多个 PEM 公钥 (PUBLIC KEY)。
	// 可选: 不配 = 没有附加公钥。配了就读并校验 (任何模式), 文件不合规拒绝启动。
	AdditionalPublicKeysFile string `env:"AKASHA_ADDITIONAL_PUBLIC_KEYS_FILE"`
}

// Database 连接数据库所需的配置。表结构迁移子命令只读这一组, 不要求其余配置。
type Database struct {
	// DBLogLevel GORM 日志级别: silent / error / warn / info (写错拒绝启动,
	// 取值由 storage.ParseLogLevel 判定)。
	// 默认 warn (只留慢查询与真实错误)。调成 info 会打印每条 SQL ——
	// 排查时很有用, 但【参数仍然不会出现】(见 storage 包的 ParameterizedQueries),
	// 所以开 info 不会把用户输入写进日志。
	DBLogLevel string `env:"AKASHA_DB_LOG_LEVEL" envDefault:"warn"`
	// 形如 user:pass@tcp(host:3306)/akasha?charset=utf8mb4&parseTime=True&loc=UTC
	// loc=UTC 而非 Local: 容器内是 UTC, 混用会让日志时间与 DB 时间对不上。parseTime=True 必须有 (storage.CheckDSN)
	DBDSN string `env:"AKASHA_DB_DSN,required,notEmpty"`
}

// minPairwiseSaltBytes 盐的最小长度: HMAC-SHA256 的密钥至少与输出等长 (32 字节)
// 才不削弱它。openssl rand -hex 32 产出 64 个字符, 远高于此线。
const minPairwiseSaltBytes = 32

// 一次联邦往返的有效期最短与最长: 短于一分钟, 在上游输口令的功夫就过期了, 谁都登录不了; 长于一小时多半是单位写错。
const (
	minFederationTTL = time.Minute
	maxFederationTTL = time.Hour
)

var (
	errPairwiseSaltTooShort = fmt.Errorf("AKASHA_PAIRWISE_SALT 至少 %d 字节 (生成: openssl rand -hex 32)", minPairwiseSaltBytes)
	errInvalidIssuer        = errors.New("AKASHA_ISSUER 不合法")
	errRefreshMaxLifetime   = errors.New("AKASHA_REFRESH_MAX_LIFETIME 必须大于 0")
	errFederationTTL        = fmt.Errorf("AKASHA_FEDERATION_TTL 要在 %s 到 %s 之间", minFederationTTL, maxFederationTTL)
	errOperatorName         = errors.New("AKASHA_OPERATOR_NAME 不能只有空白字符, 也不能含控制字符 (不配就整项不写)")
	errOperatorContactEmail = errors.New("AKASHA_OPERATOR_CONTACT_EMAIL 必须正好是一个邮箱地址, 如 contact@example.com (不带显示名与尖括号)")
)

// blankValueError 必填项的值去掉首尾空白后为空。错误信息只带变量名, 不带值。
type blankValueError struct {
	Key string
}

func (e blankValueError) Error() string {
	return e.Key + " 不能只有空白字符"
}

// LoadConfig 从进程环境读取配置并校验。任何一项不合格都返回错误, 调用方据此拒绝启动。
//
// 盐与凭证的值不会出现在错误信息里 —— 它会进日志。(这几项是字符串, 解析不会
// 失败; 时长这类写错时, 解析错误会带上写错的原值, 那些不是秘密。)
func LoadConfig() (*Config, error) {
	return loadConfigFrom(env.ToMap(os.Environ()))
}

// loadConfigFrom 从给定的环境读取配置。与进程环境解耦, 测试因此不受开发机上
// 已加载的变量影响。
func loadConfigFrom(environ map[string]string) (*Config, error) {
	cfg := &Config{}
	if err := env.ParseWithOptions(cfg, env.Options{Environment: environ}); err != nil {
		return nil, err
	}
	// 以下几项一起报, 免得改一项、重启、再撞下一项
	// (缺失或为空在上面的解析阶段就已返回, 到不了这里)
	if err := errors.Join(
		validateNotBlank(environ, cfg),
		validatePairwiseSalt(cfg.PairwiseSalt),
		validateIssuer(cfg.Issuer),
		validateRefreshMaxLifetime(cfg.RefreshMaxLifetime),
		validateFederationTTL(cfg.FederationTTL),
		validateOperatorName(cfg.OperatorName),
		validateOperatorContactEmail(cfg.OperatorContactEmail),
	); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadDatabaseConfig 只读取连接数据库所需的配置 (表结构迁移子命令用)。
func LoadDatabaseConfig() (*Database, error) {
	return loadDatabaseFrom(env.ToMap(os.Environ()))
}

func loadDatabaseFrom(environ map[string]string) (*Database, error) {
	d := &Database{}
	if err := env.ParseWithOptions(d, env.Options{Environment: environ}); err != nil {
		return nil, err
	}
	if err := validateNotBlank(environ, d); err != nil {
		return nil, err
	}
	return d, nil
}

// LoadSigningConfig 只读取签名与公钥集的配置 (公钥比对子命令用)。
func LoadSigningConfig() (*Signing, error) {
	return loadSigningFrom(env.ToMap(os.Environ()))
}

func loadSigningFrom(environ map[string]string) (*Signing, error) {
	s := &Signing{}
	if err := env.ParseWithOptions(s, env.Options{Environment: environ}); err != nil {
		return nil, err
	}
	return s, nil
}

// validateNotBlank 必填项去掉首尾空白后不能为空。
//
// notEmpty 只拦空串: 只有空格或换行的值 (例如往 Secret 里多敲了一个换行)
// 会被当成有值。这里只判断、不修改 —— 值照原样使用; 尤其是盐, 改它一个字节
// 就等于换了盐。哪些是必填项由结构体 (spec, 指针) 的 env 标签决定, 不另列一份清单。
func validateNotBlank(environ map[string]string, spec any) error {
	params, err := env.GetFieldParams(spec)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range params {
		if !p.Required && !p.NotEmpty {
			continue
		}
		if v, ok := environ[p.Key]; ok && strings.TrimSpace(v) == "" {
			errs = append(errs, blankValueError{Key: p.Key})
		}
	}
	return errors.Join(errs...)
}

// validateRefreshMaxLifetime 总寿命为 0 或负数会让每一次刷新都被拒, 等于不签 refresh ——
// 那该是一个明说的配置, 不该由写错的数值悄悄造成。
func validateRefreshMaxLifetime(d time.Duration) error {
	if d <= 0 {
		return errRefreshMaxLifetime
	}
	return nil
}

func validateFederationTTL(d time.Duration) error {
	if d < minFederationTTL || d > maxFederationTTL {
		return fmt.Errorf("%w, 现在是 %s", errFederationTTL, d)
	}
	return nil
}

// validateOperatorName 部署者名称: 不配 (空串) 可以; 配了就不能只有空白, 不能含控制字符
// (换行、制表符会让页面上那一行变形)。值照原样使用。
func validateOperatorName(name string) error {
	if name == "" {
		return nil
	}
	if strings.TrimSpace(name) == "" || strings.ContainsFunc(name, unicode.IsControl) {
		return errOperatorName
	}
	return nil
}

// validateOperatorContactEmail 联系邮箱: 不配 (空串) 可以; 配了就要 net/mail 能解析成一个地址,
// 且解析出的地址与原值完全相同 —— 带显示名、尖括号、首尾空白或多个地址的都拒绝。
// 错误信息不带原值。
func validateOperatorContactEmail(v string) error {
	if v == "" {
		return nil
	}
	addr, err := mail.ParseAddress(v)
	if err != nil || addr.Name != "" || addr.Address != v {
		return errOperatorContactEmail
	}
	return nil
}

func validatePairwiseSalt(salt string) error {
	if len(salt) < minPairwiseSaltBytes {
		return errPairwiseSaltTooShort
	}
	return nil
}

// validateIssuer issuer 必须是规范形态的绝对地址。
//
//   - https; 本机开发放行 http://localhost 与 http://127.0.0.1 (端口任意)
//   - scheme 小写且带 "//" —— 下游逐字比对 iss, 大小写不同就是另一个 issuer
//   - 不含空白字符; 有主机, 端口不为空, 无用户名部分, 无 query, 无 fragment
//     (OIDC Discovery §3 的要求)
//   - 结尾不带 "/" —— 端点地址由 issuer 直接拼接, 多一个斜杠就变成 "//token"
func validateIssuer(raw string) error {
	if strings.ContainsFunc(raw, unicode.IsSpace) {
		// 结尾多敲的一个空格 url.Parse 不拦, 上线后却改不回来
		return fmt.Errorf("%w: 不得含空白字符", errInvalidIssuer)
	}
	https := strings.HasPrefix(raw, "https://")
	if !https && !strings.HasPrefix(raw, "http://") {
		return fmt.Errorf("%w: 必须以 https:// 开头 (本机开发可用 http://localhost 或 http://127.0.0.1)", errInvalidIssuer)
	}
	u, err := url.Parse(raw)
	if err != nil {
		// 不包 url.Parse 的原错误: 它会把整个值带进日志
		return fmt.Errorf("%w: 无法解析为 URL", errInvalidIssuer)
	}
	switch {
	case u.Host == "":
		return fmt.Errorf("%w: 缺少主机", errInvalidIssuer)
	case strings.HasSuffix(u.Host, ":"):
		return fmt.Errorf("%w: 端口不得为空", errInvalidIssuer)
	case u.User != nil:
		return fmt.Errorf("%w: 不得带用户名部分", errInvalidIssuer)
	case u.RawQuery != "" || u.ForceQuery:
		return fmt.Errorf("%w: 不得带 query", errInvalidIssuer)
	case strings.Contains(raw, "#"):
		return fmt.Errorf("%w: 不得带 fragment", errInvalidIssuer)
	case strings.HasSuffix(raw, "/"):
		return fmt.Errorf("%w: 结尾不得带 /", errInvalidIssuer)
	case u.Path != "" || u.RawPath != "":
		// 与身份内核的装配同一条: 发现文档固定在根的 /.well-known/ 下, issuer 带路径时装配失败。
		// 在这里先拦下, validate-config 当场就能报出来
		return fmt.Errorf("%w: 不得带路径", errInvalidIssuer)
	}
	if !https && !isLocalDevHost(u.Hostname()) {
		return fmt.Errorf("%w: 非本机地址必须用 https", errInvalidIssuer)
	}
	return nil
}

// isLocalDevHost 允许用 http 的本机开发主机。只认这两个字面量:
// 别的主机名都可能被解析到外部, 明文 http 下令牌与 cookie 会被中间人读到。
func isLocalDevHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1"
}
