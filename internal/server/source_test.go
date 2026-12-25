package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// 示例地址一律取文档保留段: 198.51.100.0/24、203.0.113.0/24 (RFC 5737)、2001:db8::/32 (RFC 3849)。

func mustProxy(t *testing.T, header string, networks ...string) *TrustedProxy {
	t.Helper()
	p, err := NewTrustedProxy(header, networks)
	if err != nil {
		t.Fatalf("NewTrustedProxy: %v", err)
	}
	return p
}

func sourceOf(p *TrustedProxy, peer string, header string, values ...string) netip.Addr {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = peer
	for _, v := range values {
		r.Header.Add(header, v)
	}
	return p.SourceAddress(r)
}

func TestNewTrustedProxy_配置校验(t *testing.T) {
	if p, err := NewTrustedProxy("", nil); p != nil || err != nil {
		t.Errorf("都不配: 应为 nil, nil; 实际 %v, %v", p, err)
	}
	if p, err := NewTrustedProxy("  ", []string{" ", ""}); p != nil || err != nil {
		t.Errorf("只有空白: 应为 nil, nil; 实际 %v, %v", p, err)
	}
	cases := []struct {
		name     string
		header   string
		networks []string
		want     error
	}{
		{"只配了头", "X-Forwarded-For", nil, errProxyHalfConfigured},
		{"只配了网段", "", []string{"203.0.113.0/24"}, errProxyHalfConfigured},
		{"网段写坏了", "X-Forwarded-For", []string{"203.0.113.0/33"}, errProxyNetwork},
		{"单个地址没写前缀长度", "X-Forwarded-For", []string{"203.0.113.7"}, errProxyNetwork},
		{"IPv4 的 /0", "X-Forwarded-For", []string{"0.0.0.0/0"}, errProxyTooWide},
		{"IPv6 的 /0", "X-Forwarded-For", []string{"::/0"}, errProxyTooWide},
		{"两个 /1 盖住全部 IPv4", "X-Forwarded-For", []string{"0.0.0.0/1", "128.0.0.0/1"}, errProxyTooWide},
		{"IPv6 的 /6", "X-Forwarded-For", []string{"fc00::/6"}, errProxyTooWide},
		{"IPv4 写成映射的 IPv6", "X-Forwarded-For", []string{"::ffff:203.0.113.0/120"}, errProxyMapped},
		{"Forwarded 头", "forwarded", []string{"203.0.113.0/24"}, errProxyForwarded},
		{"头名带空格", "X Forwarded For", []string{"203.0.113.0/24"}, errProxyHeaderName},
		{"头名带冒号", "X-Forwarded-For:", []string{"203.0.113.0/24"}, errProxyHeaderName},
	}
	for _, c := range cases {
		if _, err := NewTrustedProxy(c.header, c.networks); !errors.Is(err, c.want) {
			t.Errorf("%s: 应报 %v, 实际 %v", c.name, c.want, err)
		}
	}
	// 对照: 合法的配置 (头名大小写不限, 网段可多个、可 IPv6, 前后空白去掉)
	if _, err := NewTrustedProxy("x-forwarded-for", []string{" 203.0.113.0/24", "2001:db8::/32 "}); err != nil {
		t.Errorf("合法的配置被拒: %v", err)
	}
}

// TestSourceAddress_不信不可信对端带来的头 ⭐ 直连进来的请求自己带的转发头不采信:
// 否则任何人都能冒充任意来源 (限流与安全日志都会被骗)。
func TestSourceAddress_不信不可信对端带来的头(t *testing.T) {
	p := mustProxy(t, "X-Forwarded-For", "203.0.113.0/24")
	got := sourceOf(p, "198.51.100.9:5555", "X-Forwarded-For", "198.51.100.200")
	if got != netip.MustParseAddr("198.51.100.9") {
		t.Errorf("对端不在可信网段, 伪造的头被采信了: %v", got)
	}
	// 对照: 同样的头从可信代理来就采信
	got = sourceOf(p, "203.0.113.5:5555", "X-Forwarded-For", "198.51.100.200")
	if got != netip.MustParseAddr("198.51.100.200") {
		t.Errorf("可信代理带来的头应被采信: %v", got)
	}
}

func TestSourceAddress(t *testing.T) {
	p := mustProxy(t, "X-Forwarded-For", "203.0.113.0/24", "2001:db8:ffff::/48")
	cases := []struct {
		name   string
		peer   string
		values []string
		want   string
	}{
		{"没有头: 对端", "203.0.113.5:1", nil, "203.0.113.5"},
		{"一跳", "203.0.113.5:1", []string{"198.51.100.1"}, "198.51.100.1"},
		{"客户端自己写的项在左边, 取最右边不可信的那个", "203.0.113.5:1", []string{"192.0.2.66, 198.51.100.1"}, "198.51.100.1"},
		{"跳过可信的中间代理", "203.0.113.5:1", []string{"198.51.100.1, 203.0.113.9"}, "198.51.100.1"},
		{"多行头按顺序连起来", "203.0.113.5:1", []string{"198.51.100.1", "203.0.113.9"}, "198.51.100.1"},
		{"全部可信: 最左边", "203.0.113.5:1", []string{"203.0.113.8, 203.0.113.9"}, "203.0.113.8"},
		{"坏项: 退回对端", "203.0.113.5:1", []string{"198.51.100.1, not-an-ip"}, "203.0.113.5"},
		{"空项: 退回对端", "203.0.113.5:1", []string{"198.51.100.1, "}, "203.0.113.5"},
		{"坏项在来源左边: 不影响", "203.0.113.5:1", []string{"garbage, 198.51.100.1"}, "198.51.100.1"},
		{"项里带端口", "203.0.113.5:1", []string{"198.51.100.1:443"}, "198.51.100.1"},
		{"IPv6 项带端口", "203.0.113.5:1", []string{"[2001:db8::1]:443"}, "2001:db8::1"},
		{"IPv6 可信代理", "[2001:db8:ffff::2]:1", []string{"2001:db8:1::5"}, "2001:db8:1::5"},
		{"IPv4 映射的 IPv6 对端", "[::ffff:203.0.113.5]:1", []string{"198.51.100.1"}, "198.51.100.1"},
		{"IPv4 映射的 IPv6 项", "203.0.113.5:1", []string{"::ffff:198.51.100.1"}, "198.51.100.1"},
	}
	for _, c := range cases {
		got := sourceOf(p, c.peer, "X-Forwarded-For", c.values...)
		if got != netip.MustParseAddr(c.want) {
			t.Errorf("%s: 得到 %v, 应为 %s", c.name, got, c.want)
		}
	}
	// 单值头 (如 X-Real-IP) 同样适用
	single := mustProxy(t, "X-Real-IP", "203.0.113.0/24")
	if got := sourceOf(single, "203.0.113.5:1", "X-Real-IP", "198.51.100.1"); got != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("单值头: %v", got)
	}
	// 配的是 X-Real-IP 时, X-Forwarded-For 不看
	if got := sourceOf(single, "203.0.113.5:1", "X-Forwarded-For", "198.51.100.1"); got != netip.MustParseAddr("203.0.113.5") {
		t.Errorf("没配的头不该被读: %v", got)
	}
}

func TestSourceAddress_没配可信代理(t *testing.T) {
	var p *TrustedProxy
	if got := sourceOf(p, "198.51.100.9:5555", "X-Forwarded-For", "198.51.100.200"); got != netip.MustParseAddr("198.51.100.9") {
		t.Errorf("没配可信代理时只用对端地址: %v", got)
	}
	if got := sourceOf(p, "@", "X-Forwarded-For"); got.IsValid() {
		t.Errorf("对端地址解析不出来时应为零值: %v", got)
	}
}

func TestSourceKey(t *testing.T) {
	cases := map[string]string{
		"198.51.100.7":           "198.51.100.7",
		"2001:db8:1:2:aaaa::1":   "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::999": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":        "2001:db8:1:3::/64",
	}
	for in, want := range cases {
		if got := sourceKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("sourceKey(%s) = %q, 应为 %q", in, got, want)
		}
	}
	if got := sourceKey(netip.Addr{}); got != "unknown" {
		t.Errorf("零值: %q", got)
	}
}

// TestSourceKeyFromContext 中间件之外按来源计数用的键: 与按来源限流同一个算法。
func TestSourceKeyFromContext(t *testing.T) {
	with := func(addr string) context.Context {
		return context.WithValue(context.Background(), requestInfoKey{}, &RequestInfo{Source: netip.MustParseAddr(addr)})
	}
	if got := SourceKeyFromContext(with("198.51.100.7")); got != "198.51.100.7" {
		t.Errorf("IPv4: %q", got)
	}
	if a, b := SourceKeyFromContext(with("2001:db8:1:2::1")), SourceKeyFromContext(with("2001:db8:1:2::ffff")); a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("同一个 /64 应当是同一个键: %q %q", a, b)
	}
	if got := SourceKeyFromContext(context.Background()); got != "unknown" {
		t.Errorf("不在请求里: %q", got)
	}
}
