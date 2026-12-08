package clientmeta

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// # 只连公网地址
//
// 取说明文档时, 对方给的是一个主机名。检查放在【建立连接的那一刻】, 对这一次真正要连的
// IP 做 (net.Dialer.Control 拿到的是解析之后的地址): 先解析一遍检查、再交给 HTTP 客户端
// 去连, 两次解析之间对方可以把名字改指向内网 (DNS rebinding)。连接建立时检查,
// 检查的就是实际连上的那个地址。
//
// 挡掉的: 本机、内网、链路本地、运营商级 NAT、组播、未指定、文档与测试用、保留, 以及
// 把 IPv4 嵌在里面的几种 IPv6 写法 (IPv4 映射、IPv4 兼容、NAT64、6to4) ——
// RFC 6890 特殊用途地址里不可全球路由的部分。
// 依据: draft-ietf-oauth-client-id-metadata-document §10.7 (不得取解析到特殊用途地址的网址)。

// errBlockedAddress 对端地址不是公网地址。
var errBlockedAddress = errors.New("对端不是公网地址")

// errBlockedNetwork 不是 TCP。
var errBlockedNetwork = errors.New("只允许 TCP 连接")

// blockedPrefixes 不许连的地址段 (除 netip 自带判断的本机、私有、链路本地、组播、未指定之外)。
var blockedPrefixes = mustParsePrefixes(
	// IPv4
	"0.0.0.0/8",       // 本网络 (RFC 791)
	"10.0.0.0/8",      // 私有 (RFC 1918)
	"100.64.0.0/10",   // 运营商级 NAT (RFC 6598)
	"127.0.0.0/8",     // 本机
	"169.254.0.0/16",  // 链路本地
	"172.16.0.0/12",   // 私有
	"192.0.0.0/24",    // IETF 协议分配 (RFC 6890)
	"192.0.2.0/24",    // 文档用 TEST-NET-1 (RFC 5737)
	"192.88.99.0/24",  // 6to4 中继 (已废弃, RFC 7526)
	"192.168.0.0/16",  // 私有
	"198.18.0.0/15",   // 基准测试 (RFC 2544)
	"198.51.100.0/24", // 文档用 TEST-NET-2
	"203.0.113.0/24",  // 文档用 TEST-NET-3
	"224.0.0.0/4",     // 组播
	"240.0.0.0/4",     // 保留, 含广播 255.255.255.255
	// IPv6
	"::/96",          // 未指定与 IPv4 兼容地址 (已废弃, 内嵌 IPv4)
	"::ffff:0:0/96",  // IPv4 映射 (检查前先还原成 IPv4, 这里再挡一次)
	"64:ff9b::/96",   // NAT64 (内嵌 IPv4, RFC 6052)
	"64:ff9b:1::/48", // 本地 NAT64 (RFC 8215)
	"100::/64",       // 丢弃 (RFC 6666)
	"2001::/23",      // IETF 协议分配, 含 Teredo (RFC 2928)
	"2001:db8::/32",  // 文档用 (RFC 3849)
	"2002::/16",      // 6to4 (内嵌 IPv4, RFC 3056)
	"3fff::/20",      // 文档用 (RFC 9637)
	"5f00::/16",      // SRv6 (RFC 9602)
	"fc00::/7",       // 唯一本地 (RFC 4193)
	"fe80::/10",      // 链路本地
	"fec0::/10",      // 站点本地 (已废弃)
	"ff00::/8",       // 组播
)

func mustParsePrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// checkPeerAddress 这个地址能不能连: 只有公网地址可以。
func checkPeerAddress(addr netip.Addr) error {
	if !addr.IsValid() {
		return errBlockedAddress
	}
	// IPv4 映射的 IPv6 (::ffff:a.b.c.d) 按里面的 IPv4 判; 带 zone 的只可能是链路本地
	addr = addr.Unmap()
	if addr.Zone() != "" || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return fmt.Errorf("%w: %s", errBlockedAddress, addr)
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s", errBlockedAddress, addr)
		}
	}
	return nil
}

// dialControl net.Dialer.Control: 连接建立之前对这一次要连的对端 (已解析成 IP 的
// "地址:端口") 做检查; 返回错误则这一次连接不建立。
func dialControl(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" {
		return fmt.Errorf("%w: %s", errBlockedNetwork, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: 对端地址无法解析", errBlockedAddress)
	}
	return checkPeerAddress(ap.Addr())
}

// dialTimeout 建立一次 TCP 连接的时限。
const dialTimeout = 3 * time.Second

// DialFunc 建立连接 (http.Transport.DialContext 的形状)。
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// publicOnlyDial 生产用的拨号: 每一次连接都经 dialControl 检查对端地址。
func publicOnlyDial() DialFunc {
	d := &net.Dialer{Timeout: dialTimeout, Control: dialControl}
	return d.DialContext
}
