package localapp

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
)

// SourcePolicy 请求的来源 (本地账号模块按来源计登录失败与发码次数) 从哪里取。
//
// 来源只信两样: 直接连过来的对端地址; 对端是配置的可信代理时, 代理写进 Header 的那一个地址。
// ⛔ 不信请求自己带的转发头: X-Forwarded-For 之类谁都能写, 信了就等于让攻击方自己挑来源 (每次换一个, 来源维度形同虚设)。
//
// 可信代理写的头格式不对 (没写、写了多份、不是一个地址) 时退回对端 (代理) 的地址, 并记一条警告: 这些请求共用一个桶,
// 正常用户不受牵连。⛔ 不回空串: 库对空来源跳过来源维度, 代理是「追加」型时攻击方自己带一个头, 拼出来的
// 「x, 真实地址」就解析不了 —— 回空串等于让他关掉来源维度。
//
// IPv6 按 /64 计 (IPv4 按单个地址): 一个 /64 通常就是一个用户的网络, 拿到它的人有 2^64 个地址可换, 按单个地址计
// 来源维度对 IPv6 就不起作用。
//
// 反过来的风险: 应用在代理后面却没配可信代理, 所有请求的来源都是代理的地址 —— 来源维度会把全站一起锁住。
// 自查: 部署后看事件里的 Source (或日志), 两个不同出口的请求应当是两个来源; 都一样就是没配对。
// 改不了时关掉来源维度 (Policy.Login.SourceDimension), 只靠账号维度。
type SourcePolicy struct {
	// TrustedProxies 可信代理的网段 (对端地址落在这里面时才读 Header)。空 = 不信任何代理。
	TrustedProxies []netip.Prefix
	// Header 可信代理写入的来源头: 只含一个地址 (如 X-Real-IP; 代理要覆盖而不是追加)。空 = 只用对端地址。
	Header string
}

// sourceOf 这次请求的来源 (对端地址认不出时为空串: 库跳过来源维度并发事件, 不拿空串当键); headerInvalid = 对端是
// 可信代理而它写的头格式不对 (这时用代理的地址)。
func (p SourcePolicy) sourceOf(r *http.Request) (source string, headerInvalid bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "", false
	}
	addr := peer.Addr().Unmap()
	if p.Header == "" || !p.trusted(addr) {
		return sourceKeyOf(addr), false
	}
	values := r.Header.Values(p.Header)
	if len(values) != 1 {
		return sourceKeyOf(addr), true
	}
	forwarded, err := netip.ParseAddr(values[0])
	if err != nil {
		return sourceKeyOf(addr), true
	}
	return sourceKeyOf(forwarded.Unmap()), false
}

// sourceKeyOf 一个地址算哪个来源: IPv4 是它自己, IPv6 是它所在的 /64。
func sourceKeyOf(addr netip.Addr) string {
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

func (p SourcePolicy) trusted(addr netip.Addr) bool {
	for _, prefix := range p.TrustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

type sourceKey struct{}

// withSource 把来源放进请求的 ctx (Config.SourceKey 从这里取); 可信代理的头格式不对时在 logger 记警告。
func (p SourcePolicy) withSource(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, invalid := p.sourceOf(r)
		if invalid {
			logger.WarnContext(r.Context(), "可信代理写的来源头格式不对, 按代理的地址计来源", "event", eventSourceHeaderInvalid,
				"header", p.Header, "proxy", source)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, source)))
	})
}

// eventSourceHeaderInvalid 可信代理的头格式不对的日志事件名。
const eventSourceHeaderInvalid = "localapp.source_header_invalid"

// sourceFromContext 给 localaccount.Config.SourceKey。
func sourceFromContext(ctx context.Context) string {
	s, _ := ctx.Value(sourceKey{}).(string)
	return s
}
