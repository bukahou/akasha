package idp

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 上游的错误。
var (
	// ErrUnknownUpstream 没有这个名字的上游
	ErrUnknownUpstream = federation.ErrUnknownUpstream
	// ErrUpstreamUnavailable 上游暂不可用 (还没取到它的发现文档; 就绪检查项的 Probe 返回它), 稍后重试
	ErrUpstreamUnavailable = federation.ErrUpstreamUnavailable
)

// buildUpstreams 按 Config.Upstreams 的说明构造上游 (federation.BuildUpstreams): 回调地址由 Issuer 推出,
// 往返 cookie 的密钥是 Secret (由 rp 经 HKDF 派生)、Secure 跟着 issuer, 回跳目标的判据是 safeNext (与联邦端点的相同)。
// 不访问网络。
func (e *Engine) buildUpstreams(cfg Config, safeNext func(next string) bool) (*federation.Registry, error) {
	providers, registry, err := federation.BuildUpstreams(cfg.Upstreams, federation.HostSettings{
		Issuer:       cfg.Issuer,
		CookieSecret: cfg.Secret,
		CookieSecure: IssuerIsHTTPS(cfg.Issuer),
		SafeNext:     safeNext,
		Logger:       cfg.Logger,
	})
	if err != nil {
		var ue *federation.UpstreamSetupError
		if errors.As(err, &ue) {
			return nil, &SetupError{Step: stepUpstream, Upstream: ue.Upstream, Err: ue.Err}
		}
		return nil, setupFailed(stepUpstream, err)
	}
	e.upstream = providers
	return registry, nil
}

// stepUpstream 构造某个上游失败 (SetupError.Upstream 是它的名字)。
const stepUpstream = "初始化上游失败"

// DiscoverUpstream 取一次名为 name 的上游的发现文档 (ctx 约束这一次请求; 已经取到过就什么都不做)。
// 宿主可以在启动时有时限地取一次, 取不到照常启动 —— Run 在后台接着取。没有这个上游 → ErrUnknownUpstream。
func (e *Engine) DiscoverUpstream(ctx context.Context, name string) error {
	return federation.DiscoverUpstream(ctx, e.upstream, name)
}
