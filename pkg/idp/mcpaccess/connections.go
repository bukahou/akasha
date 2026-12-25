package mcpaccess

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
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
	lastIssued, err := m.records.LastIssuedAt(ctx, userID, m.server.URI)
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

// Disconnect 断开一个程序: 允许收回, 它手里的令牌立即失效, 下一次调用就被拒。这个方法与下面两个都不随 ctx 取消 (用户点完就关掉
// 页面, 也要做完), 各有时限。
//
// programID 是 Program.ID, 不是 Program.Name。没有这个连接时返回 nil, 什么都不做, 也不发事件 —— 编号传错了, 看起来和断开成功一样。
//
// 返回错误 = 可能没断干净, 要对同一个编号再调一次。这时它可能已经不在 Connections 里: 重试的按钮放在出错的那一页上, 不要指望用户回到
// 列表里再点。
func (m *MCPAccess) Disconnect(ctx context.Context, userID account.UserID, programID string) error {
	if userID == "" {
		return errNoUserID
	}
	return m.consents.Revoke(ctx, m.log(), m.events, m.records, userID, programID, m.server.URI)
}

// DisconnectAll 断开 userID 的全部程序 (同一套表里别的 MCP 地址的也在内)。可以重复调; 返回错误时已断开的不会恢复, 再调一次接着做;
// 返回 nil 时他名下的令牌一张都不能用了。
//
// 用户改口令、找回口令成功之后要调它: 库不知道口令改了。漏了这一步, 借着旧口令连上来的程序赶不走。先退出其他登录, 再调它:
// 反过来的话, 拿着旧登录的人可以在两步之间再点一次允许。每个程序各有时限, 连着很多个、存储又卡住时加在一起会比较久。
func (m *MCPAccess) DisconnectAll(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errNoUserID
	}
	listing, cancel := detached(ctx)
	defer cancel()
	recs, err := m.records.ListActive(listing, userID)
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
	// 最后把他名下的整个作废一次: 上一回断开到最后一步才出错的程序, 允许已经收回、不在上面的名单里, 夹在中间签出的令牌只有这里收得到
	expiring, stop := detached(ctx)
	defer stop()
	_, err = m.records.ExpireUser(expiring, userID, op.EndedAt)
	return errors.Join(append(errs, err)...)
}

// EraseUser 注销: 删掉 userID 的全部连接与允许的记录。可以重复调。先停用账号再调: 停用之后程序的调用与续期都会被拒, 不会在
// 删的同时又连上来 (正好同时点的允许会被收回, 可能留下一行已收回的记录)。
func (m *MCPAccess) EraseUser(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errNoUserID
	}
	ctx, cancel := detached(ctx)
	defer cancel()
	return m.records.EraseUser(ctx, userID)
}

// detachedTimeout 不随请求取消的一步存储操作最多做多久。
const detachedTimeout = 10 * time.Second

func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), detachedTimeout)
}
