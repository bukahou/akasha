package localapp

import (
	"context"
	"net/http"
	"net/netip"
)

// SourcePolicy 请求的来源 (本地账号模块按来源计登录失败与发码次数) 从哪里取。
//
// 来源只信两样: 直接连过来的对端地址; 对端是配置的可信代理时, 代理写进 Header 的那一个地址。
// ⛔ 不信请求自己带的转发头: X-Forwarded-For 之类谁都能写, 信了就等于让攻击方自己挑来源 (每次换一个, 来源维度形同虚设)。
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

// sourceOf 这次请求的来源; 认不出时为空串 (库跳过来源维度并发事件, 不拿空串当键)。
func (p SourcePolicy) sourceOf(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	addr := peer.Addr().Unmap()
	if p.Header == "" || !p.trusted(addr) {
		return addr.String()
	}
	values := r.Header.Values(p.Header)
	if len(values) != 1 {
		// 没写或写了多份: 代理没按约定覆盖, 宁可认不出也不猜
		return ""
	}
	forwarded, err := netip.ParseAddr(values[0])
	if err != nil {
		return ""
	}
	return forwarded.Unmap().String()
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

// withSource 把来源放进请求的 ctx (Config.SourceKey 从这里取)。
func (p SourcePolicy) withSource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, p.sourceOf(r))))
	})
}

// sourceFromContext 给 localaccount.Config.SourceKey。
func sourceFromContext(ctx context.Context) string {
	s, _ := ctx.Value(sourceKey{}).(string)
	return s
}
