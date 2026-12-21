// Package embedapp 示例内置应用: 一个把身份内核 (pkg/idp) 嵌进自己服务的应用。
//
// 它演示嵌入方要做的全部事情:
//   - 存储: 协议状态用 sqlstore (SQLite), 账号用应用自己的成员表 (Members, 实现 account.Store);
//     库给的编号建表步骤放进应用自己的迁移 (Migrations), 库不建表; 启动时核对版本, 不够就拒绝启动
//   - 签名私钥: 第一次启动时生成并存进库, 之后读回 (schema.go; 生产要加密后再存)
//   - 用户模型故意与 akasha 不同: UUID 编号、没有用户名、三种状态 (members.go)
//   - 端点挂在 /oauth 下 (Config.Mount); 两份发现文档仍在根的 /.well-known/
//   - 应用自己的登录会话 (sessions.go)、「继续授权」页、自己画的同意界面、「已授权的应用」页 (pages.go);
//     认人与挡跨站是应用的事, 库信任应用交来的身份
//   - 本地账号模块与身份内核一起内置 (用法 ③): 邮箱与口令登录 (localaccount; 口令、计数、吊销纪元在库的表里, 成员表实现
//     找人、建号、上游身份关联、停用与删除, members_local.go; 「邮箱已验证」分两列: 上游说的、本应用验证过的, 找人与找回只认
//     后者); 会话记着认证方式, 交给身份内核写进 id_token 的 amr
//   - 上游登录由库构造与处理; 成功后汇入本地账号模块的登录出口再建会话 (AfterUpstreamWithIdentity), 失败交给应用 (UpstreamFailed)
//   - 「登录方式」页: 列出、绑定上游 (BeginLink, 由带 CSRF 令牌的 POST 发起)、解绑; 注销 (DeleteAccount 跑完整的编排)
//     (account_pages.go)
//   - 事件通知写进应用的日志
//
// 黑盒套件 (conformance) 对它跑两遍: 经上游登录 (conformance_test.go)、用口令登录 (password_test.go)。
package embedapp

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	localsql "github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
)

// Mount 身份内核的端点挂在这个前缀下。
const Mount = "/oauth"

// 应用自己的页面。
const (
	pathLogin    = "/login"
	pathContinue = "/authorize/continue"
	pathConsent  = "/authorize/consent"
	pathApps     = "/account/apps"
	pathRevoke   = "/account/apps/revoke"
)

// Config 应用的配置。
type Config struct {
	// Issuer 应用对外的地址 (https, 不带路径), 也是身份内核的 issuer
	Issuer string
	// DB 已执行过 Migrations 的连接 (sqlitedb.Open)
	DB *sql.DB
	// Secret 至少 32 字节: 身份内核算 sub 的密钥与各个 cookie 密钥的派生源。丢了 = 各客户端看到的 sub 全变
	Secret string
	// Upstream 用来登录的上游 (身份键用上游的 issuer 网址)
	Upstream federation.OIDCUpstream
	// Clients / Resources 客户端名单与资源登记 (client.NewRegistryFromFile、resource.NewRegistryFromFile)
	Clients   client.Directory
	Resources *resource.Registry
	// TrustedClientURLPrefixes 按网址认客户端时信哪些前缀 (零值 = 关); ClientMetadataTransport 取说明文档怎么连
	TrustedClientURLPrefixes clientmeta.TrustedPrefixes
	ClientMetadataTransport  idp.ClientMetadataTransport
	// TTL 零值 = DefaultTTL
	TTL    op.TTLConfig
	Logger *slog.Logger
}

// DefaultTTL 授权码与令牌的默认时长。
var DefaultTTL = op.TTLConfig{IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 30 * 24 * time.Hour,
	AuthCode: time.Minute, RefreshMaxLifetime: 90 * 24 * time.Hour}

// App 示例应用。
type App struct {
	engine   *idp.Engine
	accounts *localaccount.Accounts
	members  *Members
	sessions *sessions
	upstream string
	secure   bool
	// loginGuard 建会话的提交 (口令登录) 挡跨站: 登录 CSRF 会让受害者登进攻击者的账号, 之后的绑定把受害者的上游身份交给攻击者
	loginGuard *http.CrossOriginProtection
	logger     *slog.Logger
	mux        *http.ServeMux
}

// New 核对表结构版本, 读回 (或第一次生成) 签名私钥, 装配身份内核与应用的页面。不访问上游 (上游的发现文档在 Run 里取)。
func New(ctx context.Context, cfg Config) (*App, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.TTL == (op.TTLConfig{}) {
		cfg.TTL = DefaultTTL
	}
	if err := checkSchema(ctx, cfg.DB); err != nil {
		return nil, err
	}
	key, err := loadOrCreateSigningKey(ctx, cfg.DB)
	if err != nil {
		return nil, err
	}
	// 只公布当前这把。换私钥时, 把上一把的公钥放进第二个参数, 至少保留到旧令牌都过期
	publicKeys, err := keys.OpenStaticKeySet(key, nil, cfg.Logger)
	if err != nil {
		return nil, err
	}
	records, err := sqlstore.NewRecords(cfg.DB, sqlstore.SQLite)
	if err != nil {
		return nil, err
	}
	a := &App{
		members: NewMembers(cfg.DB), sessions: newSessions(), upstream: cfg.Upstream.Name,
		secure: idp.IssuerIsHTTPS(cfg.Issuer), loginGuard: http.NewCrossOriginProtection(), logger: cfg.Logger, mux: http.NewServeMux(),
	}
	// 浏览器带了 Sec-Fetch-Site 就按它 (只认 same-origin 与 none); 没带时比对 Origin 与 Host, 对外的地址 (issuer) 也认
	// (反向代理后面 Host 可能不是对外的主机名)。两个头都没有的不是浏览器发起的, 放行
	if err := a.loginGuard.AddTrustedOrigin(originOf(cfg.Issuer)); err != nil {
		return nil, fmt.Errorf("embedapp: issuer 不是合法的来源: %w", err)
	}
	// 本地账号模块 (用法 ③): 口令、失败计数、吊销纪元放在库的 localaccount/sqlstore 表里, 成员表由应用实现那几个小接口
	localStore, err := localsql.NewStore(cfg.DB, localsql.SQLite)
	if err != nil {
		return nil, err
	}
	a.accounts, err = localaccount.NewAccounts(localaccount.Config{
		Users: a.members, Identifiers: a.members, Creator: a.members, Identities: a.members,
		Passwords: localStore, LoginCounters: localStore, Epochs: localStore,
		// 这个应用用邮箱登录 (没有用户名)
		Policy:    localaccount.Policy{Identifiers: []localaccount.IdentifierKind{localaccount.IdentifierEmail}},
		SourceKey: sourceOf,
		Events:    a.logEvent,
		Logger:    cfg.Logger,
		// 与身份内核一起内置: 注销由身份内核编排 (Engine.DeleteAccount), 本模块的注销入口回配置错误; Eraser 交给 idp.Config.Deletion
		PairedWithEngine: true,
	})
	if err != nil {
		return nil, err
	}
	localHooks, err := a.accounts.EngineHooks()
	if err != nil {
		return nil, err
	}
	a.engine, err = idp.NewEngine(idp.Config{
		Issuer:     cfg.Issuer,
		Mount:      Mount,
		SigningKey: key,
		PublicKeys: publicKeys,
		Secret:     cfg.Secret,
		Accounts:   a.members,
		// 没有用户名; 本地账号模块交来的几样: 口令也算一种登录方式 (解绑时、有口令的成员不被上游覆盖邮箱)、注销时清本地数据、
		// 绑定与解绑的通知
		AccountPolicy: account.Policy{Username: account.NoUsername, Local: localHooks},
		Records:       records,
		// 绑定、解绑与注销: 成员表管上游身份关联与停用 / 删除; 协议状态表管按用户清理与稳定键的墓碑
		Identities:               a.members,
		Tombstones:               records,
		Deletion:                 idp.DeletionConfig{Eraser: a.members, Grants: records},
		Clients:                  cfg.Clients,
		TrustedClientURLPrefixes: cfg.TrustedClientURLPrefixes,
		ClientMetadataTransport:  cfg.ClientMetadataTransport,
		Resources:                cfg.Resources,
		Upstreams:                []federation.OIDCUpstream{cfg.Upstream},
		SignIn: idp.SignIn{
			ResumeURL:                 func(next string) string { return pathContinue + "?next=" + url.QueryEscape(next) },
			AfterUpstreamWithIdentity: a.afterUpstream,
			UpstreamFailed:            a.upstreamFailed,
			EndSession:                a.endSession,
			SessionUser:               a.sessionUser,
			AfterLink:                 a.afterLink,
		},
		Events:        a.logEvent,
		TTL:           cfg.TTL,
		DefaultLocale: "en",
		Logger:        cfg.Logger,
	})
	if err != nil {
		return nil, err
	}
	a.engine.Register(a.mux)
	a.mux.HandleFunc("GET /{$}", a.home)
	a.mux.HandleFunc("GET "+pathLogin, a.login)
	a.mux.HandleFunc("GET "+pathContinue, a.continueAuthorize)
	a.mux.HandleFunc("POST "+pathConsent, a.decideConsent)
	a.mux.HandleFunc("GET "+pathApps, a.showApps)
	a.mux.HandleFunc("POST "+pathRevoke, a.revokeApp)
	a.mux.HandleFunc("POST "+pathPasswordLogin, a.passwordLogin)
	a.mux.HandleFunc("GET "+pathMethods, a.showMethods)
	a.mux.HandleFunc("POST "+pathLink, a.beginLink)
	a.mux.HandleFunc("POST "+pathUnlink, a.unlink)
	a.mux.HandleFunc("POST "+pathDelete, a.deleteAccount)
	a.mux.HandleFunc("GET /readyz", a.ready)
	return a, nil
}

// Handler 应用的全部路由 (身份内核的端点 + 应用的页面); 请求的来源 (对端地址) 放进 ctx, 口令登录按来源计数。
func (a *App) Handler() http.Handler { return withSource(a.mux) }

// Accounts 本地账号模块 (测试与管理功能用)。
func (a *App) Accounts() *localaccount.Accounts { return a.accounts }

// Engine 身份内核 (测试与管理功能用)。
func (a *App) Engine() *idp.Engine { return a.engine }

// Members 成员存储 (管理功能用: 停用成员等)。
func (a *App) Members() *Members { return a.members }

// Run 后台任务 (清理过期记录、取上游的发现文档等), 阻塞到 ctx 取消。启动时先有时限地取一次上游的
// 发现文档: 取不到不失败, 后台会继续重试 (这期间用上游登录会得到「暂时不可用」)。
func (a *App) Run(ctx context.Context) {
	discoverCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	if err := a.engine.DiscoverUpstream(discoverCtx, a.upstream); err != nil {
		a.logger.WarnContext(ctx, "启动时取上游的发现文档失败, 后台重试", "upstream", a.upstream, "err", err)
	}
	cancel()
	a.engine.Run(ctx)
}

// ready 就绪检查: 必需项都过才 200。
func (a *App) ready(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	for _, c := range a.engine.Readiness() {
		if err := c.Probe(r.Context()); err != nil && !c.Optional {
			status = http.StatusServiceUnavailable
			a.logger.WarnContext(r.Context(), "未就绪", "check", c.Name, "err", err)
		}
	}
	w.WriteHeader(status)
}

// logEvent 身份内核的事件写进应用的日志 (事件里没有令牌, 也没有算 sub 的稳定键)。
func (a *App) logEvent(ctx context.Context, e audit.Event) {
	a.logger.InfoContext(ctx, "身份内核事件", "kind", string(e.Kind), "member", string(e.UserID), "provider", e.Provider,
		"reason", e.Reason, "created", e.Created, "client_id", e.ClientID, "resource", e.Resource, "scope", e.Scope, "grant", e.Grant)
}
