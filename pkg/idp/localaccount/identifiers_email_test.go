package localaccount

import "testing"

// 邮箱的域名部分按 IDNA 转成 ASCII: 同一个域名的几种写法 (大小写、全角、Unicode 与 xn-- 两种形式) 得到同一个值;
// 本地部分原样。
func TestNormalizeEmail_域名转ASCII(t *testing.T) {
	for in, want := range map[string]string{
		" Alice@Example.COM ":            "Alice@example.com",
		"bob@ｅｘａｍｐｌｅ.com":                "bob@example.com",
		"carol@bücher.example":           "carol@xn--bcher-kva.example",
		"carol@BÜCHER.example":           "carol@xn--bcher-kva.example",
		"carol@xn--bcher-kva.example":    "carol@xn--bcher-kva.example",
		"dave@例え.テスト":                    "dave@xn--r8jz45g.xn--zckzah",
		"Mixed.Case+tag@sub.Example.org": "Mixed.Case+tag@sub.example.org",
	} {
		got, err := normalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("%q → %q (%v), 期望 %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"a@b", "a@b.", "@example.com", "a@", "a b@example.com", "a@@example.com",
		"a@exa_mple.com",  // 不是合法的主机名字符
		"a@-example.com",  // 标签以连字符开头
		"a@xn--a.example", // 认不出的 punycode
	} {
		if got, err := normalizeEmail(bad); CodeOf(err) != CodeInvalidEmail {
			t.Errorf("%q 应不合法, 得到 %q (%v)", bad, got, err)
		}
	}
}
