package signinapp

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/sociallogin"
)

// SocialMount 第三方登录入口的端点挂在这个前缀下: 按钮链到 /auth/federation/<上游名>/start,
// 在上游处登记的回调地址是 <BaseURL>/auth/federation/<上游名>/callback。
const SocialMount = "/auth"

// Config 应用的配置。
type Config struct {
	// BaseURL 应用对外的根地址 (https://…, 不带路径; 本机测试可以是 http://): 推出给上游登记的回调地址; https 时 cookie 带 Secure
	BaseURL string
	// DB 已执行过 Migrations 的 SQLite 连接 (sqlitedb.Open)
	DB *sql.DB
	// Secret 至少 32 字节的高熵根秘密: 第三方登录的往返 cookie 密钥、本地账号的验证码与设定码密钥都由它派生 (各用途一把)
	Secret []byte
	// Upstreams 第三方登录的上游 (federation.Google(id, secret), 或任意标准 OIDC 的 federation.OIDCUpstream);
	// 一个都没有 = 只有本地注册, 登录页上没有按钮
	Upstreams []federation.OIDCUpstream
	// AdmitSocial 新的上游身份准不准建号 (第一次用它登录时问; nil = 都准)。不准的那次登录什么都不建
	AdmitSocial func(ctx context.Context, id account.UpstreamIdentity) bool
	// SocialNeedsApproval 第三方账号先建、再审: 第一次登录时照样建号, 状态是「待审批」, 批准 (UserTable.ApproveSocial) 之前不给会话。
	// false = 建好就能用。与 AdmitSocial 可以同时用 (那边不准的, 什么都不建)
	SocialNeedsApproval bool
	// SocialDeleteReauthWindow 第三方账号自助注销要的「刚登录过」; 0 = 库的默认 (10 分钟)
	SocialDeleteReauthWindow time.Duration
	// Mail 发信; nil = 没配发信: 自助注册与找回关闭 (本地账号只能由管理员建、发设定码交回给管理员转交)
	Mail localaccount.MessageSender
	// Password 口令的策略; 零值 = 库的默认
	Password localaccount.PasswordPolicy
	// PasswordReplaced 可选: 口令换掉之后 (改口令、找回) 还要做的, 例如断开连着的外部程序 (见 examples/mcpapp)。那时口令已经换了;
	// 返回错误时页面告诉用户没做完
	PasswordReplaced func(ctx context.Context, id account.UserID) error
	// EraseMore 可选: 注销时另外要删的数据 (用户行删掉之后调, 可能重复调)
	EraseMore func(ctx context.Context, id account.UserID) error
	// HomeLinks 首页上另外的链接 (登录之后显示)
	HomeLinks []Link
	// Events 另外再交给它一份两个入口的事件 (可选; 应用自己的日志总会写)
	Events audit.Observer
	// Clock nil = time.Now (本地注册入口与应用的会话用; 第三方登录入口用墙上时间)
	Clock  func() time.Time
	Logger *slog.Logger
}

// Link 页面上的一个链接。
type Link struct{ URL, Text string }

// App 示例应用: 第三方登录入口与本地注册入口并排, 共用一张用户表、各看各的那一种账号。
type App struct {
	cfg      Config
	users    *UserTable
	accounts *localaccount.Accounts
	social   *sociallogin.SocialLogin // 没有上游时为 nil
	mux      *http.ServeMux
	sessions *sessionStore
	logger   *slog.Logger
	handler  http.Handler
}

// NewSignInApp 核对表结构版本, 装配两个入口与应用的页面。不访问上游 (上游的发现文档在 Run 里取)。
func NewSignInApp(ctx context.Context, cfg Config) (*App, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.BaseURL == "" || cfg.DB == nil {
		return nil, errors.New("signinapp: BaseURL、DB 必填")
	}
	if err := checkSchema(ctx, cfg); err != nil {
		return nil, err
	}
	a := &App{
		cfg: cfg, users: NewUserTable(cfg.DB, cfg.Clock), logger: cfg.Logger,
		sessions: newSessionStore(cfg.Clock, federation.OriginIsHTTPS(cfg.BaseURL)),
	}
	var err error
	if a.accounts, err = a.newLocalAccounts(); err != nil {
		return nil, err
	}
	if len(cfg.Upstreams) > 0 {
		if a.social, err = a.newSocialLogin(); err != nil {
			return nil, err
		}
	}
	a.handler = a.routes()
	return a, nil
}

// newLocalAccounts 本地注册入口: 用户是应用的表 (只看本地账号的适配层), 口令、流程状态、计数、码放进同一个 SQLite 的
// 库表 (sqlstore)。会话归应用 (Revoker = 应用的会话表)。
func (a *App) newLocalAccounts() (*localaccount.Accounts, error) {
	cfg := a.cfg
	store, err := sqlstore.NewStore(cfg.DB, sqlstore.SQLite, sqlstore.WithClock(cfg.Clock))
	if err != nil {
		return nil, err
	}
	codeKey, err := localaccount.DeriveKey(cfg.Secret, "codes")
	if err != nil {
		return nil, err
	}
	deviceKey, err := localaccount.DeriveKey(cfg.Secret, "devices")
	if err != nil {
		return nil, err
	}
	policy := localaccount.Policy{
		Identifiers:      []localaccount.IdentifierKind{localaccount.IdentifierUsername, localaccount.IdentifierEmail},
		UsernameRequired: true,
		Registration:     localaccount.RegistrationOpen,
		Password:         cfg.Password,
	}
	if cfg.Mail == nil {
		policy.Registration = localaccount.RegistrationAdminOnly
	}
	local := a.users.Local()
	return localaccount.NewAccounts(localaccount.Config{
		Users: local, Identifiers: local, Creator: local, Eraser: local,
		Passwords: store, Flows: store, LoginCounters: store, Codes: store,
		Revoker:  a.sessions,
		Messages: cfg.Mail, DefaultLocale: "zh-CN",
		// 找回信里的长链接 (见 handlers_recovery_link.go)
		RecoveryLink: a.recoveryLinkURL,
		Policy:       policy,
		Keys: localaccount.KeyRing{
			Codes:   localaccount.KeySet{Current: codeKey},
			Devices: localaccount.KeySet{Current: deviceKey}, // 登录过的设备 (见 device_cookie.go)
		},
		// 按请求来源计登录失败与发码次数; ⚠️ 应用在反向代理后面时要改来源的取法 (见 source.go)
		SourceKey: sourceFromContext,
		Events:    a.observe,
		Logger:    cfg.Logger,
		Clock:     cfg.Clock,
	})
}

// newSocialLogin 第三方登录入口: 账号存储是应用的表 (只看第三方账号的适配层); 成功与失败交给应用的页面。
func (a *App) newSocialLogin() (*sociallogin.SocialLogin, error) {
	cfg := a.cfg
	secret, err := deriveSecret(cfg.Secret, "social-login")
	if err != nil {
		return nil, err
	}
	social := a.users.Social()
	if cfg.SocialNeedsApproval {
		social = a.users.SocialNeedingApproval()
	}
	return sociallogin.NewSocialLogin(sociallogin.Config{
		PublicURL:   cfg.BaseURL,
		Mount:       SocialMount,
		Secret:      secret,
		Upstreams:   cfg.Upstreams,
		Accounts:    social,
		Policy:      account.Policy{Admit: cfg.AdmitSocial, Username: account.NoUsername}, // 第三方账号没有用户名 (原因见 schema.go)
		AfterSignIn: a.afterSocialSignIn,
		Failed:      a.socialFailed,
		Deletion:    sociallogin.DeletionConfig{Eraser: social, ReauthWindow: cfg.SocialDeleteReauthWindow},
		Events:      a.observe,
		Logger:      cfg.Logger,
	})
}

// deriveSecret 由根秘密派生一个用途专用的秘密 (HKDF-SHA256; 十六进制, 64 个字符)。
func deriveSecret(root []byte, purpose string) (string, error) {
	if len(root) < sociallogin.MinSecretBytes {
		return "", errors.New("signinapp: Secret 至少 32 字节")
	}
	key, err := hkdf.Key(sha256.New, root, nil, "signinapp/"+purpose, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}

// Handler 应用的全部路由。
func (a *App) Handler() http.Handler { return a.handler }

// Users 应用的用户表 (管理功能与测试用: 停用账号、看是哪一种)。
func (a *App) Users() *UserTable { return a.users }

// LocalAccounts 本地注册入口 (管理功能用: 管理员建号、发设定码等)。
func (a *App) LocalAccounts() *localaccount.Accounts { return a.accounts }

// SocialLogin 第三方登录入口 (管理功能用); 没有上游时为 nil。
func (a *App) SocialLogin() *sociallogin.SocialLogin { return a.social }

// Run 后台任务, 阻塞到 ctx 取消: 取上游的发现文档 (启动时先有时限地取一次, 取不到照常启动, 后台接着取; 这期间用它登录
// 会以 unavailable 失败)、定时清掉本地注册入口过期的计数、码与流程。
func (a *App) Run(ctx context.Context) {
	for _, name := range a.upstreamNames() {
		discoverCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := a.social.DiscoverUpstream(discoverCtx, name); err != nil {
			a.logger.WarnContext(ctx, "启动时取上游的发现文档失败, 后台重试", "upstream", name, "err", err)
		}
		cancel()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if a.social != nil {
			a.social.Run(ctx)
		}
	}()
	if err := a.accounts.RunMaintenance(ctx); err != nil {
		a.logger.ErrorContext(ctx, "本地账号的定时清理退出", "err", err)
	}
	<-done
}

// AdminDeleteAccount 管理员删人: 按账号的种类交给对应的入口 (本地账号还要清口令与待用的码)。操作者经 audit.WithActor 放进
// ctx, 两个入口的事件都带上它。删用户成功之后中途失败的, 账号已读不到: 再调一次时按第三方账号的编排走完剩下的 (两边最后一步
// 都是删应用的业务数据)。
func (a *App) AdminDeleteAccount(ctx context.Context, id account.UserID) error {
	kind, err := a.users.KindOf(ctx, id)
	switch {
	case errors.Is(err, ErrNoSuchUser):
		kind = KindSocial
	case err != nil:
		return err
	}
	hooks := a.deleteHooks()
	switch {
	case kind == KindLocal:
		_, err = a.accounts.Admin.DeleteAccount(ctx, id, hooks)
	case a.social == nil:
		return errNoSocialLogin
	default:
		_, err = a.social.AdminDeleteAccount(ctx, id, hooks)
	}
	return err
}

// errNoSocialLogin 要动一个第三方账号, 但现在一个上游都没配 (以前配过、后来去掉了)。
var errNoSocialLogin = errors.New("signinapp: 没有配置第三方登录的上游, 动不了第三方账号")

// upstreamNames 上游的名字; 没有上游时为空。
func (a *App) upstreamNames() []string {
	if a.social == nil {
		return nil
	}
	return a.social.UpstreamNames()
}

// deleteHooks 两种账号注销时应用要做的: 用户行删掉之后删业务数据、结束这个账号的全部会话。
func (a *App) deleteHooks() account.DeleteHooks {
	return account.DeleteHooks{After: func(ctx context.Context, id account.UserID) error {
		if err := a.users.eraseAppData(ctx, id); err != nil {
			return err
		}
		a.sessions.endAllFor(id)
		if a.cfg.EraseMore != nil {
			return a.cfg.EraseMore(ctx, id)
		}
		return nil
	}}
}

// observe 两个入口的事件: 写进应用的日志 (事件里没有口令、码、令牌)。观察者会被并发调用。
func (a *App) observe(ctx context.Context, e audit.Event) {
	level := slog.LevelInfo
	if e.Kind.Degraded() {
		level = slog.LevelWarn
	}
	a.logger.Log(ctx, level, "账号事件", "kind", string(e.Kind), "user", string(e.UserID), "provider", e.Provider,
		"reason", e.Reason, "created", e.Created, "actor", string(e.Actor), "source", e.Source)
	if a.cfg.Events != nil {
		a.cfg.Events(ctx, e)
	}
}
