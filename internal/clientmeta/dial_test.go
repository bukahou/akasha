package clientmeta

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestDialControl_对端地址 ⭐ 真实的拨号检查函数 (net.Dialer.Control 调的就是它) 对字面地址:
// 本机、内网、链路本地、保留、嵌着 IPv4 的 IPv6 写法一律拒绝; 公网地址放行 (阳性对照)。
func TestDialControl_对端地址(t *testing.T) {
	blocked := []string{
		// IPv4
		"127.0.0.1:443", "127.255.255.254:443", // 本机
		"10.0.0.1:443", "10.255.255.255:443", // 私有
		"172.16.0.1:443", "172.31.255.255:443",
		"192.168.0.1:443", "192.168.255.255:443",
		"169.254.169.254:80",                    // 链路本地 (云主机的元数据服务就在这里)
		"100.64.0.1:443", "100.127.255.255:443", // 运营商级 NAT
		"0.0.0.0:443", "0.1.2.3:443", // 本网络
		"192.0.0.1:443", "192.0.2.10:443", "198.51.100.10:443", "203.0.113.10:443", // IETF、文档用
		"198.18.0.1:443", "198.19.255.255:443", // 基准测试
		"224.0.0.1:443", "239.255.255.255:443", // 组播
		"240.0.0.1:443", "255.255.255.255:443", // 保留、广播
		"192.88.99.1:443",
		// IPv6
		"[::1]:443", "[::]:443",
		"[::ffff:127.0.0.1]:443", "[::ffff:10.0.0.1]:443", "[::ffff:169.254.169.254]:443", // IPv4 映射
		"[::127.0.0.1]:443",                  // IPv4 兼容
		"[64:ff9b::7f00:1]:443",              // NAT64
		"[64:ff9b:1::1]:443",                 // 本地 NAT64
		"[2002:7f00:1::1]:443",               // 6to4
		"[2001::1]:443", "[2001:db8::1]:443", // Teredo、文档用
		"[3fff::1]:443", "[100::1]:443", // 文档用、丢弃
		"[fc00::1]:443", "[fd12:3456::1]:443", // 唯一本地
		"[fe80::1]:443", "[fe80::1%eth0]:443", // 链路本地
		"[fec0::1]:443", "[ff02::1]:443", // 站点本地、组播
		"[5f00::1]:443",
	}
	for _, addr := range blocked {
		if err := dialControl("tcp4", addr, nil); !errors.Is(err, errBlockedAddress) {
			t.Errorf("%s 没被拒 (%v)", addr, err)
		}
	}
	// 阳性对照: 同一个函数对公网地址放行 (边界外侧的地址)
	allowed := []string{
		"11.0.0.1:443",            // 10/8 之外
		"172.32.0.1:443",          // 172.16/12 之外
		"100.192.0.1:443",         // 100.64/10 之外
		"192.169.0.1:443",         // 192.168/16 之外
		"203.0.114.1:443",         // TEST-NET-3 之外
		"[2400::1]:443",           // 全球单播
		"[::ffff:172.32.0.1]:443", // IPv4 映射, 里面是公网地址
	}
	for _, addr := range allowed {
		if err := dialControl("tcp6", addr, nil); err != nil {
			t.Errorf("公网地址 %s 被拒: %v", addr, err)
		}
	}
	// 只许 TCP
	if err := dialControl("udp4", "172.32.0.1:443", nil); !errors.Is(err, errBlockedNetwork) {
		t.Errorf("UDP 没被拒: %v", err)
	}
	// 不是 IP:端口 的形状
	if err := dialControl("tcp4", "client.example.test:443", nil); !errors.Is(err, errBlockedAddress) {
		t.Errorf("没解析成 IP 的地址没被拒: %v", err)
	}
	if err := checkPeerAddress(netip.Addr{}); !errors.Is(err, errBlockedAddress) {
		t.Errorf("零值地址没被拒: %v", err)
	}
}

// TestPublicOnlyDial_连接时检查 ⭐ 生产用的拨号: 检查发生在连接建立那一刻, 按实际要连的地址。
//   - 本机有一个真的在听的端口: 照样连不上, 错误是「不是公网地址」而不是「连接被拒」
//   - 给的是主机名 localhost: 解析在拨号里发生, 检查拿到的是解析出的回环地址
func TestPublicOnlyDial_连接时检查(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	dial := publicOnlyDial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 阳性对照: 不经检查的普通拨号连得上这个端口 (装置是活的)
	var plain net.Dialer
	c, err := plain.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("对照的普通拨号连不上本机端口, 测试装置不对: %v", err)
	}
	c.Close()

	for _, addr := range []string{ln.Addr().String(), net.JoinHostPort("localhost", port)} {
		conn, err := dial(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Errorf("连上了本机 %s", addr)
			continue
		}
		if !errors.Is(err, errBlockedAddress) {
			t.Errorf("连 %s 的错误不是被检查挡住的: %v", addr, err)
		}
	}
}
