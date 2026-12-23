package mcpaccess

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// Caller 一次调用是谁: 哪个账号、哪个程序、被允许做什么。不含令牌。
type Caller struct {
	UserID account.UserID
	// Program 哪个程序 (ClaimedName 为空: 它只在界面上用)
	Program Program
	// Scopes 这张令牌有哪几种权限, 按登记的顺序; Server.Scopes 为空时没有
	Scopes []string
}

// HasScope 有没有这一种权限。c 为 nil (请求没有经过 Protect) 时没有。
func (c *Caller) HasScope(scope string) bool { return c != nil && slices.Contains(c.Scopes, scope) }

var (
	// ErrInvalidToken 令牌无效: 不是这里签的、过期、已断开, 或程序已不在信任之列。程序应当续期或重新连接
	ErrInvalidToken = errors.New("访问令牌无效")
	// ErrAccountUnavailable 令牌没问题, 但账号停用了或已不存在
	ErrAccountUnavailable = errors.New("账号已停用或不存在")
)

// Authenticate 核对一张访问令牌 (Authorization: Bearer 后面的那一串)。每次调用都查库, 所以断开与停用下一次就生效。
//
// 返回的错误要分三种: ErrInvalidToken、ErrAccountUnavailable, 其余 = 这会儿核对不了 (存储出错), 不能当成令牌无效 ——
// 程序会把好好的令牌扔掉, 让用户重新连接。
func (m *MCPAccess) Authenticate(ctx context.Context, token string) (*Caller, error) {
	if !op.IsOpaqueToken(token) {
		return nil, ErrInvalidToken
	}
	issued, err := m.records.FindAccessToken(ctx, op.HashOpaque(token))
	if err != nil {
		return nil, fmt.Errorf("核对访问令牌: %w", err)
	}
	// 给别的 MCP 地址签的不认 (几个入口可以共用一套表)
	if issued == nil || !issued.ExpiresAt.After(time.Now()) || issued.Refresh.Resource != m.server.URI {
		return nil, ErrInvalidToken
	}
	// 签的时候有的权限, 现在的登记里一项都没有了: 不能当成「不分权限, 全都可以」。续期那边也是同一条规则
	scopes := strings.Fields(m.server.RetainScope(issued.Scope))
	if len(scopes) == 0 && issued.Scope != "" {
		return nil, ErrInvalidToken
	}
	// 部署者从信任之列删掉的程序, 不等令牌到期
	program, err := m.known.FindByClientID(ctx, issued.Refresh.ClientID)
	if errors.Is(err, client.ErrClientNotFound) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("认程序: %w", err)
	}
	usable, err := m.accounts.AccountUsable(ctx, issued.Refresh.UserID)
	if err != nil {
		return nil, fmt.Errorf("查账号能不能用: %w", err)
	}
	if !usable {
		return nil, ErrAccountUnavailable
	}
	return &Caller{UserID: issued.Refresh.UserID, Program: Program{ID: program.ClientID, Name: program.Name}, Scopes: scopes}, nil
}
