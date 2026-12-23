package mcpaccess

import (
	"context"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
)

// Program 一个外部程序。
type Program struct {
	// ID 程序的 client_id; 按网址认的就是它说明文件的网址
	ID string
	// Name 拿来告诉用户「这是谁」: 按网址认的是网址的主机名, 固定名单里的是登记的名字
	Name string
	// ClaimedName 程序在说明文件里自称的名字, 没有人核实过, 显示时要标明; 固定名单里的为空
	ClaimedName string
}

// programDirectories 认程序的两种做法: front 用在授权请求 (可能去取说明文件), back 用在换令牌、撤销、核对令牌与只要名字的地方
// (只按可信前缀认, 不去取: 对方的网站打不开, 不该让已经连着的断掉)。
func (m *MCPAccess) programDirectories(cfg Config) (front, back client.Directory, err error) {
	var frontChain, backChain client.Chain
	if cfg.Programs != nil {
		frontChain, backChain = append(frontChain, cfg.Programs), append(backChain, cfg.Programs)
	}
	if cfg.TrustedPrograms.Enabled() {
		byURL, err := clientmeta.NewDirectory(clientmeta.Options{
			Prefixes: cfg.TrustedPrograms, SourceKey: cfg.SourceKey,
			Dial: cfg.DocumentTransport.Dial, RootCAs: cfg.DocumentTransport.RootCAs, Logger: cfg.Logger,
		})
		if err != nil {
			return nil, nil, err
		}
		frontChain, backChain = append(frontChain, byURL), append(backChain, byURL.Offline())
	}
	// 程序的网址不能就是签发方或 MCP 地址自己: 「谁签的」「给谁用的」「谁在用」会分不清
	// (draft-ietf-oauth-client-id-metadata-document §10.1)
	reserved := map[string]bool{cfg.Issuer: true, cfg.Server.URL: true}
	return programDirectory{inner: frontChain, reserved: reserved, mismatched: m.expireImpostor},
		programDirectory{inner: backChain, reserved: reserved}, nil
}

type programDirectory struct {
	inner    client.Directory
	reserved map[string]bool
	// mismatched 取到的说明文件写的是别的网址时调; nil = 不管
	mismatched func(ctx context.Context, programID string)
}

func (d programDirectory) FindByClientID(ctx context.Context, clientID string) (*client.Client, error) {
	if d.reserved[clientID] {
		return nil, client.ErrClientNotFound
	}
	c, err := d.inner.FindByClientID(ctx, clientID)
	var me *client.MetadataError
	if d.mismatched != nil && errors.As(err, &me) && me.Reason == clientmeta.ReasonClientIDMismatch {
		d.mismatched(ctx, clientID)
	}
	return c, err
}

// impostorTimeout 作废一个程序名下全部令牌最多做多久。
const impostorTimeout = 10 * time.Second

// expireImpostor 这个网址上现在放的是别人的说明文件: 之前签给它的全部立即作废 (draft-ietf-oauth-client-id-metadata-document §6.1)。
// 不随请求取消; 失败只留痕, 下一次再取到时再试。
func (m *MCPAccess) expireImpostor(ctx context.Context, programID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), impostorTimeout)
	defer cancel()
	expired, err := m.records.ExpireClient(ctx, programID, time.Now())
	if err != nil {
		m.log().ErrorContext(ctx, "程序的说明文件写的是别的网址, 作废它的令牌失败", "event", "mcp.program_mismatch", "client_id", programID, "err", err)
		return
	}
	if expired > 0 {
		m.log().WarnContext(ctx, "程序的说明文件写的是别的网址, 已作废它的全部令牌", "event", "mcp.program_mismatch", "client_id", programID, "refresh_expired", expired)
	}
}
