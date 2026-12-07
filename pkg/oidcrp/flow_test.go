package oidcrp

import (
	"testing"
)

// TestDefaultSafeNext ⭐ 开放重定向的第一道闸。
//
// 放行一个外部 URL 的后果: 用户在【可信域名】上正常完成登录, 却被送去钓鱼站 ——
// 地址栏全程显示的是本站, 用户没有任何察觉的机会。
//
// 最容易漏的是 "//evil.com": 它以 / 开头, 长得像本站路径, 但浏览器把它当作
// 【协议相对 URL】解析成 https://evil.com。只判 HasPrefix(next, "/") 会直接放行它。
func TestDefaultSafeNext(t *testing.T) {
	// 放行表同时是阳性对照: 下面的拒绝表若因判定过严而"全拒", 这里会先红。
	allow := []string{
		"/",
		"/anime/123",
		"/app/home",
		"/search?q=x&page=2",
		"/a/b/c#frag",
		"/a%20b",              // 编码过的空格
		"/作品/1",               // 非 ASCII 路径
		"/a%5Cb",              // 解码后的反斜杠不在开头, 不构成协议相对地址
		"/search?q=%2F%2Fx",   // query 里的编码不影响落点
		"/a/b?next=%2F%09%2F", // 同上: 只有路径决定跳到哪
	}
	deny := []string{
		"",                        // 缺失
		"https://evil.test/steal", // 绝对 URL
		"http://evil.test",        //
		"//evil.test",             // ⭐ 协议相对 URL —— 浏览器当绝对地址
		"//evil.test/path",        //
		`/\evil.test`,             // ⭐ 部分浏览器等价于 //evil.test
		"anime/123",               // 相对路径, 拼接后落点不可控
		"javascript:alert(1)",     // 伪协议
		"\\\\evil.test",           // UNC 风格
		"%2Fevil.test",            // 解码后像绝对路径, 原样却是相对路径

		// ⭐ 控制字符: 浏览器解析 URL 前先删掉制表符、换行、回车,
		// "/\t/evil.test" 于是变成 "//evil.test"。其余控制字符一并拒绝。
		"/\t/evil.test",
		"/\n/evil.test",
		"/\r/evil.test",
		"/\t\\evil.test", // 制表符 + 反斜杠
		"/\t\t/evil.test",
		"/\x0b/evil.test", // 垂直制表符
		"/\x00/evil.test", // NUL
		"/\x7f/evil.test", // DEL
		"/app/\thome",     // 控制字符不在开头也拒绝
		"/app?x=\n",       // query 里的控制字符同样拒绝

		// 反斜杠出现在任何位置都拒绝: 部分浏览器把它当作 "/"
		`/app\home`,
		`/app?x=\`,

		// ⭐ 二次编码: 浏览器把 %09、%2F 当普通路径字符, 本身无害;
		// 但消费方若再解码一次就会变成上面那些形态。按解码后的路径再判一次。
		"/%09/evil.test",
		"/%0A/evil.test",
		"/%0d/evil.test",
		"/%2F/evil.test",
		"/%2f/evil.test",
		"/%5Cevil.test",
		"/%5cevil.test",
		"/a/%7F",
	}

	for _, s := range allow {
		if !DefaultSafeNext(s) {
			t.Errorf("%q 被拒了, 它是合法的本站路径", s)
		}
	}
	for _, s := range deny {
		if DefaultSafeNext(s) {
			t.Errorf("⚠️ %q 被放行 —— 开放重定向", s)
		}
	}
}

// TestConfigDefaults 留空的配置项必须落到安全的默认值。
//
// 尤其 Scopes: 空着不补的话请求只带 openid, 遵守规范的 provider 按 scope
// 分发 claims —— 结果是拿到一个除了 sub 什么都没有的 id_token, 建号时
// 连昵称和邮箱都没有。这种失败不会报错, 只会让新用户档案是空的。
func TestConfigDefaults(t *testing.T) {
	// 不调 New (它会去拉 discovery, 需要网络), 只验证补默认值那段逻辑。
	// 把它单独拎出来测, 是因为"忘了补默认值"不会让编译或运行失败。
	cfg := Config{}
	applyDefaults(&cfg)

	if len(cfg.Scopes) == 0 {
		t.Error("Scopes 未补默认值 —— 只带 openid 会拿到没有任何用户资料的 id_token")
	}
	if cfg.FlowTTL <= 0 {
		t.Error("FlowTTL 未补默认值 —— 0 意味着 cookie 一出生就过期")
	}
	if cfg.SafeNext == nil {
		t.Error("SafeNext 未补默认值 —— nil 会在 Start 里 panic")
	}
	if cfg.Logger == nil {
		t.Error("Logger 未补默认值")
	}
	if cfg.CookiePrefix == "" {
		t.Error("CookiePrefix 未补默认值 —— 空前缀会让 cookie 名以裸 state 开头")
	}
}
