package localapp

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

// 来源只信对端地址, 与可信代理写的那一个地址: 不可信的对端带的头一律不看; 可信代理没按约定写 (没写、写了多份、
// 不是一个地址) 时认不出 (空串), 不猜。
func TestSourcePolicy_只信可信代理(t *testing.T) {
	proxy := SourcePolicy{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Header: "X-Real-IP"}
	cases := []struct {
		name   string
		policy SourcePolicy
		remote string
		header []string
		want   string
	}{
		{"没配代理: 用对端地址, 不看头", SourcePolicy{}, "198.51.100.7:4321", []string{"203.0.113.1"}, "198.51.100.7"},
		{"对端不在可信网段: 不看头", proxy, "198.51.100.7:4321", []string{"203.0.113.1"}, "198.51.100.7"},
		{"可信代理写的地址", proxy, "192.0.2.10:4321", []string{"203.0.113.1"}, "203.0.113.1"},
		{"可信代理写的 IPv6 地址", proxy, "192.0.2.10:4321", []string{"2001:db8::1"}, "2001:db8::1"},
		{"可信代理没写: 认不出", proxy, "192.0.2.10:4321", nil, ""},
		{"可信代理写了两份: 认不出", proxy, "192.0.2.10:4321", []string{"203.0.113.1", "203.0.113.2"}, ""},
		{"可信代理写的是一串转发链: 认不出", proxy, "192.0.2.10:4321", []string{"203.0.113.1, 198.51.100.9"}, ""},
		{"IPv4 映射的 IPv6 对端按 IPv4 算", SourcePolicy{}, "[::ffff:198.51.100.7]:4321", nil, "198.51.100.7"},
		{"对端地址认不出", SourcePolicy{}, "not-an-address", nil, ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/signin", nil)
		r.RemoteAddr = c.remote
		for _, v := range c.header {
			r.Header.Add("X-Real-IP", v)
		}
		if got := c.policy.sourceOf(r); got != c.want {
			t.Errorf("%s: 得到 %q, 期望 %q", c.name, got, c.want)
		}
	}
}
