package securityheaders

import (
	"strings"
	"testing"
)

// TestContentSecurityPolicy_放行表单目标 同意页要放行这一次的回调来源; 其余指令不变,
// 不像来源的值丢弃 (挡住把分号、引号塞进策略改写别的指令)。
func TestContentSecurityPolicy_放行表单目标(t *testing.T) {
	base := ContentSecurityPolicy()
	if !strings.Contains(base, "form-action 'self';") {
		t.Fatalf("基础策略的 form-action 不对: %s", base)
	}
	got := ContentSecurityPolicy("https://app.example.test", "http://127.0.0.1:53682", "http://[::1]:9000")
	for _, want := range []string{
		"form-action 'self' https://app.example.test http://127.0.0.1:53682 http://[::1]:9000;",
		"frame-ancestors 'none'", "default-src 'none'", "base-uri 'none'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("策略缺 %q: %s", want, got)
		}
	}
	for _, bad := range []string{
		"https://a.example.test; script-src *", "'unsafe-inline'", "javascript://x",
		"https://a.example.test/path", "https://", "*", "https://a b",
	} {
		if p := ContentSecurityPolicy(bad); p != base {
			t.Errorf("不像来源的 %q 进了策略: %s", bad, p)
		}
	}
}
