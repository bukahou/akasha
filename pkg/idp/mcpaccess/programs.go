package mcpaccess

import (
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/op"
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
func programDirectories(cfg Config) (front, back client.Directory, err error) {
	var frontChain, backChain client.Chain
	if cfg.Programs != nil {
		frontChain, backChain = append(frontChain, cfg.Programs), append(backChain, cfg.Programs)
	}
	if cfg.TrustedPrograms.Enabled() {
		byURL, err := clientmeta.NewDirectory(clientmeta.Options{
			Prefixes: cfg.TrustedPrograms, SourceKey: cfg.SourceKey,
			Dial: cfg.DocumentTransport.Dial, RootCAs: cfg.DocumentTransport.RootCAs, Logger: cfg.Logger,
			Reserved:   func(programID string) bool { return programID == cfg.Issuer || programID == cfg.Server.URL },
			OnMismatch: op.MismatchedClientExpirer(cfg.Records, cfg.Logger),
		})
		if err != nil {
			return nil, nil, err
		}
		frontChain, backChain = append(frontChain, byURL), append(backChain, byURL.Offline())
	}
	return frontChain, backChain, nil
}
