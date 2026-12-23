package securityheaders

import (
	"strings"
	"testing"
)

// 同意页的策略只比全站的少一条 form-action, 别的逐项相同。
func TestConsentContentSecurityPolicy_只少form_action(t *testing.T) {
	base := ContentSecurityPolicy()
	for _, want := range []string{
		"default-src 'none'", "style-src 'unsafe-inline'", "img-src https: data:", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'",
	} {
		if !hasDirective(base, want) {
			t.Errorf("全站的策略缺 %q: %s", want, base)
		}
	}
	got := ConsentContentSecurityPolicy()
	if strings.Contains(got, "form-action") {
		t.Errorf("同意页的策略还限制表单的去处: %s", got)
	}
	if want := strings.Replace(base, "; form-action 'self'", "", 1); got != want {
		t.Errorf("同意页的策略 %s\n期望 %s", got, want)
	}
}

func hasDirective(policy, directive string) bool {
	for _, d := range strings.Split(policy, "; ") {
		if d == directive {
			return true
		}
	}
	return false
}
