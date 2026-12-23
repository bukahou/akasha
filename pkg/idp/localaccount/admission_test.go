package localaccount

import (
	"context"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

func TestAdmitEmailDomains_名单要合法(t *testing.T) {
	for _, bad := range [][]string{nil, {""}, {"a@b.example"}, {"*.example.com"}, {"localhost"}, {"exa mple.com"}} {
		if _, err := AdmitEmailDomains(bad...); err == nil {
			t.Errorf("%q 应当报错", bad)
		}
	}
	a, err := AdmitEmailDomains("@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if a.Admit(context.Background(), AdmitRequest{Email: "u@example.com"}) != nil {
		t.Fatal("名单里的域名应放行")
	}
}

func TestAdmitUpstream_没验证过的邮箱不交给准入(t *testing.T) {
	a, _ := AdmitEmailDomains("example.com")
	admit := AdmitUpstream(a)
	ctx := context.Background()
	if !admit(ctx, account.UpstreamIdentity{Provider: "p", Subject: "s", Email: "u@example.com", EmailVerified: true}) {
		t.Fatal("验证过的名单内邮箱应放行")
	}
	if admit(ctx, account.UpstreamIdentity{Provider: "p", Subject: "s", Email: "u@example.com"}) {
		t.Fatal("上游没说验证过的邮箱冒充了名单里的域名")
	}
	if !AdmitUpstream(AdmitAll())(ctx, account.UpstreamIdentity{}) || AdmitUpstream(AdmitNone())(ctx, account.UpstreamIdentity{}) {
		t.Fatal("全放行 / 全拒绝的适配不对")
	}
}
