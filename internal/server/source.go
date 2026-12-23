package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxy 部署在反向代理后面时, 来源地址从哪个请求头取、只在请求来自哪些网段时才信。
//
// # 为什么要两项都配
//
// 请求头谁都能写。直连进来的请求自己带一个 X-Forwarded-For, 若照单全收, 任何人都能
// 冒充任意来源 —— 按来源地址的限流形同虚设, 安全日志里的来源也不可信。所以只有当
// 连接的对端 (直接连到本进程的那一方) 属于配置的代理网段时, 才读这个头; 其余一律用
// 对端地址。反过来, 部署在代理后面却不配, 所有请求的来源都是代理自己 —— 所有人共用
// 一个限流配额, 日志里也分不出谁是谁。
//
// # 怎么从头里取
//
// 头的值按逗号分开 (X-Forwarded-For 这种一路追加的列表; X-Real-IP、CF-Connecting-IP
// 这种单值的头就是只有一项的列表), 从右往左看: 右边的是离本进程近的代理追加的,
// 跳过属于可信网段的项, 第一个不属于的就是来源。全部属于可信网段时取最左边那项。
// 途中遇到不是 IP 地址的项 (写坏了的头), 整个头不采信, 退回对端地址。
// 项里带端口 ("198.51.100.1:443"、"[2001:db8::1]:443") 时只取地址。
type TrustedProxy struct {
	header   string
	networks []netip.Prefix
}

var (
	errProxyHalfConfigured = errors.New("可信代理的请求头与网段要么都配、要么都不配: 只配一项时请求头不会被读, 多半是漏配了另一项")
	errProxyHeaderName     = errors.New("可信代理的请求头名不合法")
	errProxyForwarded      = errors.New("不支持 Forwarded 头 (RFC 7239 的 for= 语法); 请用 X-Forwarded-For 或代理提供的单值头 (如 X-Real-IP)")
	errProxyNetwork        = errors.New("可信代理网段不合法")
	errProxyTooWide        = errors.New("可信代理网段太宽 (IPv4 至少 /8, IPv6 至少 /7): 几个就能盖住全部地址, 等于相信任何人写的请求头")
	errProxyMapped         = errors.New("可信代理网段是 IPv4 的, 就按 IPv4 写 (如 203.0.113.0/24): 写成 ::ffff: 开头的永远对不上")
)

// NewTrustedProxy 按配置建可信代理; header 与 networks 都为空时返回 nil (来源地址就是
// 对端地址)。networks 是 CIDR 写法 (如 "203.0.113.0/24"、"2001:db8::/32"), 单个地址
// 也要写成 /32 或 /128。
func NewTrustedProxy(header string, networks []string) (*TrustedProxy, error) {
	header = strings.TrimSpace(header)
	var nonEmpty []string
	for _, n := range networks {
		if n = strings.TrimSpace(n); n != "" {
			nonEmpty = append(nonEmpty, n)
		}
	}
	if header == "" && len(nonEmpty) == 0 {
		return nil, nil
	}
	if header == "" || len(nonEmpty) == 0 {
		return nil, errProxyHalfConfigured
	}
	if !isHeaderName(header) {
		return nil, fmt.Errorf("%w: %q", errProxyHeaderName, header)
	}
	header = http.CanonicalHeaderKey(header)
	if header == "Forwarded" {
		return nil, errProxyForwarded
	}
	p := &TrustedProxy{header: header}
	for _, n := range nonEmpty {
		prefix, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %v", errProxyNetwork, n, err)
		}
		if prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %q", errProxyMapped, n)
		}
		if widest := map[bool]int{true: 8, false: 7}[prefix.Addr().Is4()]; prefix.Bits() < widest {
			return nil, fmt.Errorf("%w: %q", errProxyTooWide, n)
		}
		p.networks = append(p.networks, prefix.Masked())
	}
	return p, nil
}

// SourceAddress 这个请求的来源地址 (规则见 TrustedProxy)。p 为 nil 时就是对端地址。
// 对端地址也解析不出来时返回零值。
func (p *TrustedProxy) SourceAddress(r *http.Request) netip.Addr {
	peer := peerAddress(r)
	if p == nil || !p.trusts(peer) {
		return peer
	}
	var hops []string
	for _, v := range r.Header.Values(p.header) {
		hops = append(hops, strings.Split(v, ",")...)
	}
	if len(hops) == 0 {
		return peer
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, ok := parseHop(hops[i])
		if !ok {
			return peer
		}
		if i == 0 || !p.trusts(addr) {
			return addr
		}
	}
	return peer
}

func (p *TrustedProxy) trusts(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, n := range p.networks {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// peerAddress 连接的对端地址 (r.RemoteAddr 是 "ip:port")。IPv4 映射的 IPv6 地址还原成 IPv4。
func peerAddress(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// parseHop 请求头里的一项: IP 地址, 或带端口的 IP 地址。
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// isHeaderName 是否是合法的请求头名 (RFC 9110 §5.6.2 的 token)。
func isHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// SourceKeyFromContext 这次请求按来源地址限流时用的键 (与 RateLimitBySource 相同的算法)。
// 不在请求里 (没有请求上下文) 时是 "unknown"。给中间件之外、也要按来源限量的地方用。
func SourceKeyFromContext(ctx context.Context) string {
	if info := RequestInfoFrom(ctx); info != nil {
		return sourceKey(info.Source)
	}
	return sourceKey(netip.Addr{})
}

// sourceKey 按来源地址限流时用的键: IPv4 是整个地址; IPv6 取前 64 位。
//
// 一个 IPv6 用户 (一户人家、一台云主机) 通常分到整个 /64, 里面的地址随便换 ——
// 按单个地址限流, 换一个地址就是一个新配额, 还会把限流表撑满。
func sourceKey(addr netip.Addr) string {
	if !addr.IsValid() {
		return "unknown"
	}
	if addr.Is6() {
		prefix, err := addr.Prefix(64)
		if err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}
