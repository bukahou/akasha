package signinapp

import (
	"context"
	"net/http"
	"net/netip"
)

// 请求的来源: 本地注册入口按它计登录失败 (同一个来源拿一个口令撞很多账号时被限) 与发码次数。
//
// 这里取直接连过来的对端地址 (http.Request.RemoteAddr), 不看请求自己带的转发头 (谁都能写)。
// ⚠️ 应用在反向代理后面时要改成从可信代理头取, 否则对端都是代理、所有人算一个来源, 一个人试错口令会把全站一起锁住;
// 做法见 examples/localapp 的 SourcePolicy。改不了时关掉来源维度 (localaccount.SourceDimensionOff), 只靠账号维度。

type sourceKey struct{}

// withSource 把来源放进请求的 ctx (localaccount.Config.SourceKey 从那里取)。
func withSource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, requestSource(r))))
	})
}

// sourceFromContext 给 localaccount.Config.SourceKey。
func sourceFromContext(ctx context.Context) string {
	source, _ := ctx.Value(sourceKey{}).(string)
	return source
}

// requestSource 对端地址算哪个来源: IPv4 是它自己, IPv6 是它所在的 /64 (拿到一个 /64 的人有 2^64 个地址可换)。
// 认不出时为空串: 库跳过来源维度并发事件。对端地址请求方改不了, 所以这里可以这样做; ⚠️ 改成读代理头之后不行 —— 头认不出时要
// 退回代理的地址, 否则弄坏那个头就能绕过来源计数 (examples/localapp 的 SourcePolicy 是这样做的)。
func requestSource(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	addr := peer.Addr().Unmap()
	if addr.Is4() {
		return addr.String()
	}
	network, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ""
	}
	return network.String()
}
