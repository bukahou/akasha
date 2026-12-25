package mcpapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"

	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
)

const (
	// MCPPath 用户在程序里填的地址是 <BaseURL> + MCPPath
	MCPPath = "/mcp"
	// connectMount 授权、令牌、撤销三个端点挂在这个前缀下
	connectMount = "/connect"
	allowPath    = "/connect/confirm"
	programsPath = "/account/programs"
)

// Config 应用的配置。
type Config struct {
	// SignIn 登录那一半 (库、对外地址、上游、发信……)。PasswordReplaced、EraseMore、HomeLinks 由这个包填
	SignIn signinapp.Config
	// ConnectSecret 至少 32 字节的随机值, 只给 MCP 入口用。换掉它, 已连接的程序不受影响
	ConnectSecret string
	// TrustedPrograms 信任哪些程序 (它们说明文件网址的前缀); 零值 = 一个都不信
	TrustedPrograms clientmeta.TrustedPrefixes
	// DocumentTransport 取程序的说明文件时怎么连; 零值 = 只连公网
	DocumentTransport mcpaccess.DocumentTransport
}

// App 示例应用。
type App struct {
	signIn  *signinapp.App
	access  *mcpaccess.MCPAccess
	notes   *noteTable
	logger  *slog.Logger
	handler http.Handler
}

// Migrations 建表的全部步骤, 依次是登录那一半的、MCP 入口的、便签的。上线过的应用要按上线的先后在后面追加, 不能像这里一样重新拼。
func Migrations() []string {
	steps := signinapp.Migrations()
	for _, s := range sqlstore.SQLite.Migrations(sqlstore.ComponentMCPAccess) {
		steps = append(steps, s.Script())
	}
	return append(steps, noteSchema)
}

// NewApp 装配。不访问网络。
func NewApp(ctx context.Context, cfg Config) (*App, error) {
	if err := sqlstore.CheckSchema(ctx, cfg.SignIn.DB, sqlstore.SQLite, sqlstore.ComponentMCPAccess); err != nil {
		return nil, fmt.Errorf("mcpapp: MCP 入口的表结构版本不够 (先执行 Migrations): %w", err)
	}
	a := &App{notes: &noteTable{db: cfg.SignIn.DB}, logger: cfg.SignIn.Logger}
	if a.logger == nil {
		a.logger = slog.Default()
	}

	signIn := cfg.SignIn
	signIn.PasswordReplaced = func(ctx context.Context, id account.UserID) error { return a.access.DisconnectAll(ctx, id) }
	signIn.EraseMore = func(ctx context.Context, id account.UserID) error {
		return errors.Join(a.access.EraseUser(ctx, id), a.notes.eraseAll(ctx, id))
	}
	signIn.HomeLinks = append(signIn.HomeLinks, signinapp.Link{URL: programsPath, Text: "已连接的程序"})
	var err error
	if a.signIn, err = signinapp.NewSignInApp(ctx, signIn); err != nil {
		return nil, err
	}
	if a.access, err = a.newMCPAccess(cfg); err != nil {
		return nil, err
	}
	if a.handler, err = a.routes(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *App) newMCPAccess(cfg Config) (*mcpaccess.MCPAccess, error) {
	records, err := sqlstore.NewMCPRecords(cfg.SignIn.DB, sqlstore.SQLite)
	if err != nil {
		return nil, err
	}
	return mcpaccess.NewMCPAccess(mcpaccess.Config{
		Issuer: cfg.SignIn.BaseURL,
		Mount:  connectMount,
		Server: mcpaccess.Server{
			URL:  cfg.SignIn.BaseURL + MCPPath,
			Name: "示例便签",
			Scopes: []resource.Scope{
				{Name: scopeRead, Description: map[string]string{"zh-CN": "读取你的便签", "en": "Read your notes"}},
				{Name: scopeWrite, Description: map[string]string{"zh-CN": "替你写新的便签", "en": "Write new notes for you"}},
			},
			InitialScopes: []string{scopeRead}, // 第一次只要读; 真要写的时候程序再来问一次
		},
		Secret:            cfg.ConnectSecret,
		TrustedPrograms:   cfg.TrustedPrograms,
		Accounts:          a.signIn.Users(), // 一张用户表放两种账号, 编号不会重复
		Records:           records,
		RequestPage:       func(handle string) string { return allowPath + "?" + url.Values{"request": {handle}}.Encode() },
		RequestFailed:     a.requestFailed,
		SourceKey:         signinapp.SourceOf,
		DocumentTransport: cfg.DocumentTransport,
		Logger:            cfg.SignIn.Logger,
	})
}

// 按来源限流: 每次授权写一行库, 每次换令牌查库。配额要容得下几个人在同一个出口地址后面。
var connectRule = ratelimit.Rule{Rate: 1, Burst: 60}

const maxTrackedSources = 10000

// routes 程序直接调的 (MCP 地址、签发的端点、说明文件) 在外层, 不经过登录那一半的跨站防护 (http.CrossOriginProtection): 它们不靠 cookie, 而
// 那一层会拒掉网页里的程序的 POST。其余是登录那一半的路由, 加上这个包的两个页面。
func (a *App) routes() (http.Handler, error) {
	limiter, err := ratelimit.NewMemory(connectRule, maxTrackedSources)
	if err != nil {
		return nil, err
	}
	a.signIn.Handle("GET "+allowPath, a.allowForm)
	a.signIn.Handle("POST "+allowPath, a.allowSubmit)
	a.signIn.Handle("GET "+programsPath, a.programsPage)
	a.signIn.Handle("POST "+programsPath+"/disconnect", a.disconnect)

	issuing := http.NewServeMux()
	a.access.Register(issuing)
	limited := limitBySource(limiter, issuing)
	mux := http.NewServeMux()
	mux.Handle(connectMount+"/", limited)
	mux.Handle("/.well-known/", limited)
	mux.Handle(allowPath, a.signIn.Handler())
	mux.Handle(MCPPath, a.access.Protect(a.MCPServer(), mcpaccess.ProtectOptions{ScopesFor: scopesFor}))
	mux.Handle("/", a.signIn.Handler())
	return signinapp.WithSource(mux), nil
}

func limitBySource(limiter ratelimit.Limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := limiter.Take(r.Context(), signinapp.SourceOf(r.Context())); !d.Allowed {
			op.WriteRateLimited(w, d.RetryAfter)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Handler 应用的全部路由。
func (a *App) Handler() http.Handler { return a.handler }

// SignIn 登录那一半 (管理功能与测试用)。
func (a *App) SignIn() *signinapp.App { return a.signIn }

// Access MCP 入口 (测试用)。
func (a *App) Access() *mcpaccess.MCPAccess { return a.access }

// Run 后台任务, 阻塞到 ctx 取消。
func (a *App) Run(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.access.Run(ctx)
	}()
	a.signIn.Run(ctx)
	<-done
}
