package client

import "testing"

// TestLocalhostPortForPublicClients 公开客户端登记的 localhost 回调忽略端口; 只忽略端口。
func TestLocalhostPortForPublicClients(t *testing.T) {
	public := &Client{ClientType: TypePublic, RedirectURIs: []string{"http://localhost/callback"}}

	t.Run("任意端口放行, 不带端口也放行", func(t *testing.T) {
		for _, uri := range []string{
			"http://localhost:1/callback",
			"http://localhost:53682/callback",
			"http://localhost:65535/callback",
			"http://localhost/callback",
		} {
			if err := public.ValidateRedirectURI(uri); err != nil {
				t.Errorf("公开客户端的 localhost 回调应忽略端口: %s", uri)
			}
		}
	})

	t.Run("登记时带了端口也一样", func(t *testing.T) {
		c := &Client{ClientType: TypePublic, RedirectURIs: []string{"http://localhost:8899/callback"}}
		if err := c.ValidateRedirectURI("http://localhost:1234/callback"); err != nil {
			t.Errorf("登记值带端口时, 公开客户端仍应忽略端口: %v", err)
		}
	})

	t.Run("端口之外逐字比对", func(t *testing.T) {
		denied := map[string]string{
			"https://localhost:5000/callback":        "协议不同",
			"HTTP://localhost:5000/callback":         "协议大小写不同",
			"http://LOCALHOST:5000/callback":         "主机大小写不同",
			"http://localhost.:5000/callback":        "主机多一个点",
			"http://127.0.0.1:5000/callback":         "主机换成 IP",
			"http://localhost:5000/callback/":        "路径多一个斜杠",
			"http://localhost:5000/Callback":         "路径大小写不同",
			"http://localhost:5000/%63allback":       "路径换了编码写法",
			"http://localhost:5000/callback?x=1":     "多了查询参数",
			"http://localhost:5000/callback#x":       "多了 fragment",
			"http://localhost:5000/callback#":        "多了空 fragment",
			"http://u@localhost:5000/callback":       "多了用户名部分",
			"http://localhost.example.test/callback": "形似 localhost 的域名",
			"http://localhost:/callback":             "端口为空",
		}
		for uri, why := range denied {
			if err := public.ValidateRedirectURI(uri); err == nil {
				t.Errorf("%s 却被放行: %s", why, uri)
			}
		}
	})

	t.Run("机密客户端仍逐字比对", func(t *testing.T) {
		conf := &Client{ClientType: TypeConfidential, RedirectURIs: []string{"http://localhost:8899/callback"}}
		if err := conf.ValidateRedirectURI("http://localhost:8899/callback"); err != nil {
			t.Errorf("机密客户端精确匹配被拒: %v", err)
		}
		if err := conf.ValidateRedirectURI("http://localhost:1234/callback"); err == nil {
			t.Error("机密客户端的 localhost 回调被忽略了端口")
		}
	})

	t.Run("登出回跳不放宽", func(t *testing.T) {
		c := &Client{ClientType: TypePublic, PostLogoutRedirectURIs: []string{"http://localhost/bye"}}
		if err := c.ValidatePostLogoutRedirectURI("http://localhost:4000/bye"); err == nil {
			t.Error("登出回跳的 localhost 被忽略了端口")
		}
	})
}

// TestLoopbackExemption_原串逐字 IP 字面量的端口豁免同样只放宽端口: 路径的编码写法不同、
// 协议大小写不同都不算同一个回调。
func TestLoopbackExemption_原串逐字(t *testing.T) {
	c := &Client{RedirectURIs: []string{"http://127.0.0.1:0/callback", "http://[::1]/callback"}}
	for _, uri := range []string{"http://127.0.0.1:4000/callback", "http://[::1]:4000/callback", "http://[::1]/callback"} {
		if err := c.ValidateRedirectURI(uri); err != nil {
			t.Errorf("本机 IP 回调应忽略端口: %s", uri)
		}
	}
	for _, uri := range []string{
		"http://127.0.0.1:4000/%63allback",
		"HTTP://127.0.0.1:4000/callback",
		"http://[::1]:4000/callback/",
		"http://[0:0:0:0:0:0:0:1]:4000/callback",
	} {
		if err := c.ValidateRedirectURI(uri); err == nil {
			t.Errorf("端口之外有差别却被放行: %s", uri)
		}
	}
}
