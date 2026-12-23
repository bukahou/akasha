package mcpaccess

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/internal/background"
	"github.com/bukahou/akasha/pkg/idp/internal/readiness"
	"github.com/bukahou/akasha/pkg/idp/internal/sealed"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// 由 Config.Secret 派生的密钥, 每种用途一把。
const (
	ticketKeyInfo       = "mcpaccess-allow-ticket-v1"
	refreshReuseKeyInfo = "mcpaccess-refresh-reuse-v1"
)

// MCPAccess 装配好的 MCP 入口。由 NewMCPAccess 一次装配; 之后只读, 可并发使用。
type MCPAccess struct {
	issuer string
	server *resource.Resource
	// metadataPath、metadataURL MCP 地址的说明文件在哪 (见 resourcemetadata.go); origins 允许的网页来源
	metadataPath, metadataURL string
	origins                   []string

	life        Lifetimes
	ticketKey   []byte
	accounts    Accounts
	records     store.MCPRecords
	requestPage func(handle string) string

	// known 认不认得一个程序 (不去取说明文件)
	known    client.Directory
	handler  *op.Handler
	consents *consent.Gate
	janitor  *op.Janitor

	logger *slog.Logger
	events audit.Observer
}

// ReadinessCheck 一项就绪检查 (Name、Optional、Probe); 与第三方登录入口的是同一个类型。
type ReadinessCheck = readiness.Check

// NewMCPAccess 校验配置并装配。不访问网络, 不读写存储。
func NewMCPAccess(cfg Config) (*MCPAccess, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("MCP 入口的配置不完整: %w", err)
	}
	life := cfg.Lifetimes.withDefaults()
	resources, server, err := resource.NewSingleRegistry(resource.Resource{
		URI: cfg.Server.URL, Name: cfg.Server.Name, Scopes: cfg.Server.Scopes, DefaultScopes: cfg.Server.InitialScopes,
		AccessTokenTTL: life.AccessToken,
	})
	if err != nil {
		return nil, fmt.Errorf("MCP 入口的配置不完整: Server: %w", err)
	}
	reuse, err := op.NewRefreshReuse(life.RefreshReuse, sealed.DeriveKey(cfg.Secret, refreshReuseKeyInfo))
	if err != nil {
		return nil, fmt.Errorf("MCP 入口的配置不完整: %w", err)
	}
	serverURL, err := url.Parse(server.URI)
	if err != nil {
		return nil, fmt.Errorf("MCP 入口的配置不完整: Server: %w", err)
	}
	m := &MCPAccess{
		issuer: cfg.Issuer, metadataPath: metadataPathOf(serverURL), origins: append([]string{originOf(serverURL)}, cfg.Server.AllowedOrigins...),
		server: server, life: life, ticketKey: sealed.DeriveKey(cfg.Secret, ticketKeyInfo),
		accounts: cfg.Accounts, records: cfg.Records, requestPage: cfg.RequestPage, logger: cfg.Logger, events: cfg.Events,
		janitor: op.NewJanitor(cfg.Records, life.Connection, op.WithLogger(cfg.Logger)),
	}
	m.metadataURL = serverURL.Scheme + "://" + serverURL.Host + m.metadataPath
	m.consents = consent.NewRecordGate(cfg.Records, m.allowedNow)
	front, back, err := programDirectories(cfg)
	if err != nil {
		return nil, fmt.Errorf("装配按网址认程序失败: %w", err)
	}
	m.known = back
	svc := op.NewResourceService(cfg.Records, usersOf(cfg.Accounts), cfg.Issuer,
		op.TTLConfig{Refresh: life.Idle, RefreshMaxLifetime: life.Connection, AuthCode: codeTTL},
		op.WithLogger(cfg.Logger), op.WithRefreshReuse(reuse), op.WithEvents(cfg.Events))
	if m.handler, err = op.NewHandler(op.HandlerDeps{
		Service: svc, Clients: front, BackChannelClients: back, ClientMetadataDocuments: cfg.TrustedPrograms.Enabled(),
		ListedClients: cfg.Programs != nil, OnlyResource: server, Resources: resources, Consent: m.consents, Park: m.park,
		Pages: noticePagesOf(cfg.RequestFailed), Issuer: cfg.Issuer, Realm: cfg.Issuer, Mount: cfg.Mount, Logger: cfg.Logger, Events: cfg.Events,
	}); err != nil {
		return nil, fmt.Errorf("装配端点失败: %w", err)
	}
	return m, nil
}

// Run 清理过期的记录, 阻塞到 ctx 取消。任务 panic 时拦下、记日志与事件 (engine.task_panicked)、退避之后重启。
func (m *MCPAccess) Run(ctx context.Context) {
	background.Supervisor{Logger: m.logger, Events: m.events}.RunAll(ctx, []background.Task{{Name: "mcp_janitor", Run: m.janitor.Run}})
}

// Readiness 存储现在能不能用。非必需项: 它坏了只影响连着的程序。
func (m *MCPAccess) Readiness() []ReadinessCheck {
	return []ReadinessCheck{{Name: "mcp-records", Optional: true, Probe: func(ctx context.Context) error {
		_, err := m.records.FindCode(ctx, op.HashOpaque("readiness"))
		return err
	}}}
}

// allowedNow 点过的一次允许现在还管不管用 (consent.Validity): 从点的那一刻起最长 Lifetimes.Connection; 之后超过
// Lifetimes.Idle 没有连接或续期过的也不算了。不管用的当成没点过: 要重新问, 手里的 refresh 不再续, 也不列在「已连接的程序」里。
func (m *MCPAccess) allowedNow(ctx context.Context, userID account.UserID) (func(consent.Record) bool, error) {
	lastIssued, err := m.records.LastIssuedAt(ctx, userID, m.server.URI)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return func(rec consent.Record) bool {
		lastUsed := rec.CreatedAt
		if at := lastIssued[rec.ClientID]; at.After(lastUsed) {
			lastUsed = at
		}
		return now.Before(rec.CreatedAt.Add(m.life.Connection)) && now.Before(lastUsed.Add(m.life.Idle))
	}, nil
}

// usersOf 协议核心按编号问用户能不能用: 不存在与停用在这里是同一个答案。
func usersOf(accounts Accounts) op.UserReader { return usableUsers{accounts} }

type usableUsers struct{ accounts Accounts }

func (u usableUsers) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	usable, err := u.accounts.AccountUsable(ctx, id)
	if err != nil || !usable {
		return nil, err
	}
	return &account.User{ID: id, Enabled: true}, nil
}

func (m *MCPAccess) log() *slog.Logger {
	if m.logger == nil {
		return slog.Default()
	}
	return m.logger
}

// errNoUserID 应用交来的用户编号为空。
var errNoUserID = errors.New("用户编号为空")
