package localapp

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
)

// Config 应用的配置。
type Config struct {
	// BaseURL 应用对外的地址 (https://…; 本机测试可以是 http://): access 令牌的 iss 与 aud; https 时 cookie 带 Secure
	BaseURL string
	// DB 已执行过 Migrations 的 SQLite 连接 (sqlitedb.Open)
	DB *sql.DB
	// Secret 至少 32 字节的高熵根秘密 (应用已有的就行): 验证码与设定码的 HMAC 密钥由它派生。
	// 换掉它 = 在途的码全部作废 (轮换见 localaccount.KeySet)
	Secret []byte
	// Mail 发信; nil = 没配发信: 自助注册与找回关闭, 只能由管理员建号、发设定码交回给管理员转交
	Mail localaccount.MessageSender
	// Source 请求的来源从哪里取 (见 SourcePolicy: 只信配置的可信代理)
	Source SourcePolicy
	// Admin 启动时建的第一个管理员 (已存在就什么都不做); 首次登录必须改口令
	Admin BootstrapAdmin
	// Password 口令的策略; 零值 = 库的默认 (argon2id 19 MiB / 2 遍 / 1 线程, 最短 8)
	Password localaccount.PasswordPolicy
	// AccessTTL access 令牌的有效期; 0 = 15 分钟
	AccessTTL time.Duration
	// Events 另外再交给它一份事件 (可选; 应用自己的日志总会写)
	Events audit.Observer
	// Clock nil = time.Now
	Clock  func() time.Time
	Logger *slog.Logger
}

// BootstrapAdmin 第一个管理员 (部署者自己)。口令来自部署参数, 过不了口令策略时拒绝启动。
type BootstrapAdmin struct {
	Username, Email, Password string
}

// App 示例应用。
type App struct {
	cfg      Config
	accounts *localaccount.Accounts
	users    *Users
	tokens   *accessTokens
	secure   bool
	logger   *slog.Logger
	handler  http.Handler

	mu     sync.Mutex
	counts map[audit.Kind]int
}

// New 核对表结构版本、装配本地账号模块、建第一个管理员、挂上路由。
func New(ctx context.Context, cfg Config) (*App, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = 15 * time.Minute
	}
	if cfg.BaseURL == "" || cfg.DB == nil || cfg.Admin.Username == "" {
		return nil, errors.New("localapp: BaseURL、DB、Admin.Username 必填")
	}
	if err := checkSchema(ctx, cfg); err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, users: NewUsers(cfg.DB, cfg.Clock), secure: strings.HasPrefix(cfg.BaseURL, "https://"),
		logger: cfg.Logger, counts: map[audit.Kind]int{}}
	var err error
	if a.tokens, err = newAccessTokens(cfg.BaseURL, cfg.AccessTTL, cfg.Clock); err != nil {
		return nil, err
	}
	if a.accounts, err = a.newAccounts(); err != nil {
		return nil, err
	}
	a.tokens.revoked = a.accounts.RevocationChecker()
	if _, err := a.accounts.Admin.Bootstrap(ctx, localaccount.BootstrapAccount{
		Username: cfg.Admin.Username, Email: cfg.Admin.Email, Password: cfg.Admin.Password, AppData: appData{Role: RoleAdmin},
	}); err != nil {
		return nil, err
	}
	a.handler = a.routes()
	return a, nil
}

// newAccounts 本地账号模块: 用户模型是应用自己的表 (Users), 其余 (口令、流程状态、计数、码、会话、吊销纪元)
// 都放进同一个 SQLite 的库表 (sqlstore)。设定码有效期长 (24 小时), 必须放持久的后端: 这里就是 SQLite。
func (a *App) newAccounts() (*localaccount.Accounts, error) {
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
		// 没配发信: 自助注册要发码, 关掉; 管理员建号、发设定码 (交回) 照样可用
		policy.Registration = localaccount.RegistrationAdminOnly
	}
	return localaccount.NewAccounts(localaccount.Config{
		Users: a.users, Identifiers: a.users, Creator: a.users, Eraser: a.users,
		Passwords: store, Flows: store, LoginCounters: store, Codes: store, Sessions: store, Epochs: store,
		IssueAccess: a.tokens.issue,
		Messages:    cfg.Mail,
		// 找回信里的长链接。那一页由前端画: 从片段里取出随机串 (片段不发给服务器, 不进访问日志与 Referer), 用 history.replaceState
		// 从地址栏去掉, 显示填新口令的表单; 提交时才交给 /recovery/complete。域名取自部署的配置, 不取自请求的 Host
		RecoveryLink: func(token localaccount.RecoveryLinkToken) string {
			return cfg.BaseURL + "/recovery#token=" + string(token)
		},
		Policy: policy,
		Keys: localaccount.KeyRing{
			Codes:   localaccount.KeySet{Current: codeKey},
			Devices: localaccount.KeySet{Current: deviceKey}, // 登录过的设备 (见 device_cookie.go)
		},
		SourceKey: sourceFromContext,
		Events:    a.observe,
		Logger:    cfg.Logger,
		Clock:     cfg.Clock,
	})
}

// Handler 应用的全部路由。
func (a *App) Handler() http.Handler { return a.handler }

// Users 应用的用户表 (管理功能与测试用)。
func (a *App) Users() *Users { return a.users }

// Run 定时清掉过期的计数、码、流程与会话 (每小时一轮), 阻塞到 ctx 取消。
func (a *App) Run(ctx context.Context) error { return a.accounts.RunMaintenance(ctx) }

// observe 本地账号模块的事件: 写进应用的日志 (事件里没有口令、码、令牌), 并按种类计数 —— 指标由事件派生
// (登录成败、锁定、发码失败、降级都有对应的事件, 不必另接指标库)。观察者会被并发调用 (投递失败的事件在投递的 goroutine 里发)。
func (a *App) observe(ctx context.Context, e audit.Event) {
	a.mu.Lock()
	a.counts[e.Kind]++
	a.mu.Unlock()
	level := slog.LevelInfo
	if e.Kind.Degraded() {
		level = slog.LevelWarn
	}
	a.logger.Log(ctx, level, "本地账号事件", "kind", string(e.Kind), "user", string(e.UserID), "actor", string(e.Actor),
		"reason", e.Reason, "dimension", e.Dimension, "source", e.Source, "method", e.Method)
	if a.cfg.Events != nil {
		a.cfg.Events(ctx, e)
	}
}

// EventCount 某种事件到现在发生了几次 (指标的例子; 真实的应用把 observe 接到自己的计数器上)。
func (a *App) EventCount(k audit.Kind) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.counts[k]
}
