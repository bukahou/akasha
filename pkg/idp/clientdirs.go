package idp

import (
	"log/slog"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// newClientDirectories 客户端登记的两种视图: 前信道 (授权请求) 与后信道 (换令牌、撤销等)。
//
// 没列可信前缀时两者都只是固定名单, 与不支持按网址认时完全相同。列了时, 两者都先查固定
// 名单, 认不出再按网址认: 前信道会去取说明文档, 后信道只按前缀认、不取文档。取文档的次数
// 按来源与全体各限一道 —— 它管的是本服务往外发请求, 不是别人往里来的量。
func newClientDirectories(cfg Config, logger *slog.Logger) (front, back client.Directory, err error) {
	if !cfg.TrustedClientURLPrefixes.Enabled() {
		return cfg.Clients, cfg.Clients, nil
	}
	byURL, err := clientmeta.NewDirectory(clientmeta.Options{
		Prefixes:      cfg.TrustedClientURLPrefixes,
		SourceKey:     cfg.SourceKey,
		MaxSourceKeys: cfg.MaxSourceKeys,
		Dial:          cfg.ClientMetadataTransport.Dial,
		RootCAs:       cfg.ClientMetadataTransport.RootCAs,
		Reserved:      func(clientID string) bool { return clientID == cfg.Issuer || isResource(cfg.Resources, clientID) },
		OnMismatch:    op.MismatchedClientExpirer(cfg.Records, logger),
		Logger:        logger,
	})
	if err != nil {
		return nil, nil, err
	}
	return client.Chain{cfg.Clients, byURL}, client.Chain{cfg.Clients, byURL.Offline()}, nil
}

// isResource 这个网址是不是登记着的资源地址。
func isResource(resources *resource.Registry, uri string) bool {
	if resources == nil {
		return false
	}
	_, err := resources.FindResource(uri)
	return err == nil
}
