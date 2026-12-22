package consent

import "testing"

// TestCovers 同意过的范围是否包含这次要的。
func TestCovers(t *testing.T) {
	cases := []struct {
		granted, requested string
		want               bool
	}{
		{"a b", "a", true},
		{"a b", "b a", true},
		{"a b", "a b c", false},
		{"a", "", false}, // 请求的范围为空 = 不分范围 (整个资源), 比同意过的大
		{"", "", true},
		{"", "a", false},
		{"ab", "a", false},
	}
	for _, c := range cases {
		if got := covers(c.granted, c.requested); got != c.want {
			t.Errorf("covers(%q, %q) = %v", c.granted, c.requested, got)
		}
	}
}
