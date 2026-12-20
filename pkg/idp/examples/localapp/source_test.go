package localapp

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

// 来源只信对端地址, 与可信代理写的那一个地址: 不可信的对端带的头一律不看。可信代理没按约定写 (没写、写了多份、
// 不是一个地址) 时退回对端 (代理) 的地址 —— 来源维度照样有一个桶, 只有这些格式不对的请求共用它, 正常用户不受牵连;
// 空串会让库跳过来源维度, 攻击方自己带一个头就能关掉它。IPv6 按 /64 计, IPv4 按单个地址。
func TestSourcePolicy_只信可信代理(t *testing.T) {
	proxy := SourcePolicy{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Header: "X-Real-IP"}
	cases := []struct {
		name    string
		policy  SourcePolicy
		remote  string
		header  []string
		want    string
		invalid bool
	}{
		{"没配代理: 用对端地址, 不看头", SourcePolicy{}, "198.51.100.7:4321", []string{"203.0.113.1"}, "198.51.100.7", false},
		{"对端不在可信网段: 不看头", proxy, "198.51.100.7:4321", []string{"203.0.113.1"}, "198.51.100.7", false},
		{"可信代理写的地址", proxy, "192.0.2.10:4321", []string{"203.0.113.1"}, "203.0.113.1", false},
		{"可信代理写的 IPv6 地址: 按 /64", proxy, "192.0.2.10:4321", []string{"2001:db8::1"}, "2001:db8::/64", false},
		{"同一个 /64 里的另一个地址是同一个来源", proxy, "192.0.2.10:4321", []string{"2001:db8::ffff:1:2:3"}, "2001:db8::/64", false},
		{"另一个 /64 是另一个来源", proxy, "192.0.2.10:4321", []string{"2001:db8:0:1::1"}, "2001:db8:0:1::/64", false},
		{"IPv6 的对端: 按 /64", SourcePolicy{}, "[2001:db8::5]:4321", nil, "2001:db8::/64", false},
		{"可信代理没写: 退回代理的地址", proxy, "192.0.2.10:4321", nil, "192.0.2.10", true},
		{"可信代理写了两份: 退回代理的地址", proxy, "192.0.2.10:4321", []string{"203.0.113.1", "203.0.113.2"}, "192.0.2.10", true},
		{"可信代理写的是一串转发链 (追加型代理, 攻击方自带了一个): 退回代理的地址", proxy, "192.0.2.10:4321", []string{"203.0.113.1, 198.51.100.9"}, "192.0.2.10", true},
		{"IPv4 映射的 IPv6 对端按 IPv4 算", SourcePolicy{}, "[::ffff:198.51.100.7]:4321", nil, "198.51.100.7", false},
		{"对端地址认不出", SourcePolicy{}, "not-an-address", nil, "", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/signin", nil)
		r.RemoteAddr = c.remote
		for _, v := range c.header {
			r.Header.Add("X-Real-IP", v)
		}
		if got, invalid := c.policy.sourceOf(r); got != c.want || invalid != c.invalid {
			t.Errorf("%s: 得到 (%q, 头不对 = %v), 期望 (%q, %v)", c.name, got, invalid, c.want, c.invalid)
		}
	}
}
