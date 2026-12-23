package mcpaccess

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// Connection 「已连接的程序」页上的一项: 用户允许过、现在还管用的一个程序。同一个程序连了几次 (几台电脑上的) 合成一项。
type Connection struct {
	// Program 断开时把 Program.ID 交回 Disconnect
	Program Program
	// Scopes 它有哪几种权限与说明 (按登记的顺序); 空 = 不分权限
	Scopes []resource.Scope
	// ConnectedAt 什么时候连的 (最早的、还管用的那一次允许)
	ConnectedAt time.Time
	// LastUsedAt 最近一次连接或续期的时刻: 一直在用的程序大约每 Lifetimes.AccessToken 更新一次, 不是最近一次调用的时刻。
	// 零值 = 点了允许, 程序还没来取令牌
	LastUsedAt time.Time
}

// Connections userID 已连接的程序, 按连接的先后。
func (m *MCPAccess) Connections(ctx context.Context, userID account.UserID) ([]Connection, error) {
	if userID == "" {
		return nil, errNoUserID
	}
	apps, err := m.consents.AuthorizedApps(ctx, m.handler, userID)
	if err != nil {
		return nil, err
	}
	names, err := m.records.ClaimedNames(ctx, userID)
	if err != nil {
		return nil, err
	}
	lastIssued, err := m.records.LastIssuedAt(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []Connection
	for _, app := range apps {
		if app.Resource != m.server.URI {
			continue // 同一套表里别的 MCP 地址的
		}
		c := Connection{Program: Program{ID: app.ClientID, Name: app.ClientName, ClaimedName: names[app.ClientID]}, ConnectedAt: app.Since}
		for _, s := range m.server.Scopes {
			if slices.Contains(app.Scopes, s.Name) {
				c.Scopes = append(c.Scopes, s)
			}
		}
		if at := lastIssued[app.ClientID]; !at.Before(app.Since) {
			c.LastUsedAt = at // 早于这次允许的是上一回断开之前的
		}
		out = append(out, c)
	}
	return out, nil
}

// Disconnect 断开一个程序 (programID 是 Program.ID): 允许收回, 它手里的令牌立即失效, 下一次调用就被拒。没有这个连接时返回 nil。
// 返回错误 = 可能没断干净, 要让用户再点一次。
func (m *MCPAccess) Disconnect(ctx context.Context, userID account.UserID, programID string) error {
	if userID == "" {
		return errNoUserID
	}
	return m.consents.Revoke(ctx, m.log(), m.events, m.records, userID, programID, m.server.URI)
}

// DisconnectAll 断开 userID 的全部程序 (同一套表里别的 MCP 地址的也在内)。可以重复调; 返回错误时已断开的不会恢复, 再调一次接着做。
//
// 用户改口令、找回口令成功之后要调它 (在退出其他登录之后): 库不知道口令改了。漏了这一步, 借着旧口令连上来的程序赶不走。
func (m *MCPAccess) DisconnectAll(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errNoUserID
	}
	recs, err := m.records.ListActive(ctx, userID)
	if err != nil {
		return err
	}
	type key struct{ program, resource string }
	done := map[key]bool{}
	var errs []error
	for _, rec := range recs {
		k := key{rec.ClientID, rec.Resource}
		if done[k] {
			continue
		}
		done[k] = true
		errs = append(errs, m.consents.Revoke(ctx, m.log(), m.events, m.records, userID, k.program, k.resource))
	}
	return errors.Join(errs...)
}

// EraseUser 注销: 删掉 userID 的全部连接与允许的记录。可以重复调。先停用账号再调: 停用之后程序的调用与续期都会被拒, 不会在
// 删的同时又连上来。
func (m *MCPAccess) EraseUser(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errNoUserID
	}
	return m.records.EraseUser(ctx, userID)
}
