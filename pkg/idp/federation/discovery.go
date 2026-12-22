package federation

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/rp"
)

// 上游的发现文档: 在后台取, 取到之后定期重取 (为什么见 OIDCProvider)。

// retryPolicy 取发现文档失败后的重试间隔: 从 initial 起每次翻倍, 不超过 max。
type retryPolicy struct {
	initial time.Duration
	max     time.Duration
}

// discoveryRetry 默认的重试间隔。上游恢复后最多再等 max 才重新可用;
// 失败期间每个实例的出站请求不多于每分钟一次。
var discoveryRetry = retryPolicy{initial: time.Second, max: time.Minute}

// refreshPolicy 取到发现文档之后多久重取一次: 平时隔 interval; 重取失败时隔 retry 再试。
type refreshPolicy struct {
	interval time.Duration
	retry    time.Duration
}

// discoveryRefresh 默认的重取间隔。端点很少变, 变的时候上游一般让新旧并存一段时间。
var discoveryRefresh = refreshPolicy{interval: time.Hour, retry: 5 * time.Minute}

// 留痕日志的事件名 (固定, 便于检索)。
const (
	// eventUpstreamRefreshFailed 重取发现文档失败, 继续用旧的
	eventUpstreamRefreshFailed = "federation.discovery_refresh_failed"
	// eventUpstreamChanged 重取到的发现文档变了, 换用新的
	eventUpstreamChanged = "federation.upstream_changed"
	// eventUpstreamDiscoveryFailed 取上游的发现文档失败, 稍后重试
	eventUpstreamDiscoveryFailed = "federation.discovery_failed"
	// eventUpstreamReady 取到了上游的发现文档, 这个上游可以用了
	eventUpstreamReady = "federation.upstream_ready"
)

// Discover 取一次上游的发现文档; 已经取到过就什么都不做。ctx 约束这一次请求。
func (p *OIDCProvider) Discover(ctx context.Context) error {
	if p.client.Load() != nil {
		return nil
	}
	c, err := rp.NewClient(ctx, p.cfg)
	if err != nil {
		return err
	}
	if p.client.CompareAndSwap(nil, c) {
		p.log.InfoContext(ctx, "上游就绪", "event", eventUpstreamReady)
	}
	return nil
}

// RunDiscovery 取发现文档直到成功, 或 ctx 取消。失败后按 retry 退避再试, 每次失败留痕。
// 已经取到过就立即返回。
func (p *OIDCProvider) RunDiscovery(ctx context.Context) {
	delay := p.retry.initial
	for attempt := 1; ; attempt++ {
		err := p.Discover(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		p.log.WarnContext(ctx, "取上游的发现文档失败, 稍后重试; 在此之前用这个上游登录不可用",
			"event", eventUpstreamDiscoveryFailed, "attempt", attempt, "retry_in", delay.String(), "err", err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(delay*2, p.retry.max)
	}
}

// MaintainDiscovery 取发现文档直到成功 (同 RunDiscovery), 之后定期重取, 直到 ctx 取消。
func (p *OIDCProvider) MaintainDiscovery(ctx context.Context) {
	p.RunDiscovery(ctx)
	for delay := p.refresh.interval; ; {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = p.refresh.interval
		if err := p.refreshDiscovery(ctx); err != nil && ctx.Err() == nil {
			delay = p.refresh.retry
			p.log.WarnContext(ctx, "重取上游的发现文档失败, 继续用旧的", "event", eventUpstreamRefreshFailed,
				"retry_in", delay.String(), "err", err)
		}
	}
}

// refreshDiscovery 重取一次发现文档。内容变了才换用新的 (旧的缓存着验签的公钥)。
func (p *OIDCProvider) refreshDiscovery(ctx context.Context) error {
	fresh, err := rp.NewClient(ctx, p.cfg)
	if err != nil {
		return err
	}
	if fresh.SameDiscovery(p.client.Load()) {
		return nil
	}
	p.client.Store(fresh)
	p.log.InfoContext(ctx, "上游的发现文档变了, 换用新的", "event", eventUpstreamChanged)
	return nil
}
