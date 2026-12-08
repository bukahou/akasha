package login

import (
	"net/url"
	"testing"
)

// TestPageURL 登录页地址逐字节与别处原先拼出来的相同 (下游与浏览器看到的跳转地址不变),
// 且 next 经编码后能原样取回。
func TestPageURL(t *testing.T) {
	next := "/authorize?response_type=code&client_id=example-app&state=a b&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb"
	cases := []struct{ next, reason, want string }{
		{next, "", "/login?next=" + url.QueryEscape(next)},
		{"", ReasonInternal, "/login?error=internal"},
		{"", ReasonBanned, "/login?error=banned"},
		{"/account/authorized-apps", "", "/login?next=%2Faccount%2Fauthorized-apps"},
		{next, ReasonCancelled, "/login?error=cancelled&next=" + url.QueryEscape(next)},
		{"", "", "/login"},
	}
	for _, c := range cases {
		got := PageURL(c.next, c.reason)
		if got != c.want {
			t.Errorf("PageURL(%q, %q) = %q\n期望 %q", c.next, c.reason, got, c.want)
		}
		u, err := url.Parse(got)
		if err != nil || u.Path != pagePath || u.Query().Get("next") != c.next || u.Query().Get("error") != c.reason {
			t.Errorf("%q 取不回原来的参数", got)
		}
	}
	// 每个原因码都有文案 (页面不会显示空白提示)
	for _, code := range []string{ReasonCancelled, ReasonState, ReasonUpstream, ReasonUnavailable, ReasonBanned, ReasonInternal} {
		if _, ok := errorKeyByCode[code]; !ok {
			t.Errorf("原因码 %q 没有文案", code)
		}
	}
}
