package idp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 托管形 (akasha 服务的形态) 不开本地账号: 账号这一侧的每个入口 (绑定、再认证、解绑、列出、注销) 都回 ErrNotEmbedded, 什么都不做;
// 协议端点与路由表与没有这些入口时相同; 上游回调不经带意图的分流。
func TestHostedForm_账号这一侧的入口都回ErrNotEmbedded(t *testing.T) {
	cfg := minimalConfig(t)
	cfg.Upstreams = []federation.OIDCUpstream{testUpstream("up")}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.acct != nil {
		t.Fatal("托管形装配了账号这一侧的入口")
	}
	ctx := t.Context()
	who := Authenticated{UserID: "u-1", At: time.Now()}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	for name, call := range map[string]func() error{
		"BeginLink":   func() error { _, err := e.BeginLink(httptest.NewRecorder(), r, "up", who, ""); return err },
		"BeginReauth": func() error { _, err := e.BeginReauth(httptest.NewRecorder(), r, "up", who, ""); return err },
		"UnlinkUpstream": func() error {
			return e.UnlinkUpstream(ctx, who, "up", "s")
		},
		"LinkedUpstreams": func() error { _, err := e.LinkedUpstreams(ctx, "u-1"); return err },
		"DeleteAccount": func() error {
			_, err := e.DeleteAccount(ctx, who, account.DeleteHooks{})
			return err
		},
		"AdminDeleteAccount": func() error {
			_, err := e.AdminDeleteAccount(ctx, "u-1", account.DeleteHooks{})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrNotEmbedded) {
			t.Errorf("%s: %v, 期望 ErrNotEmbedded", name, err)
		}
	}
	// 托管形的协议端点没有变 (与 op 的路由表同一份)
	want := []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/jwks", "/authorize",
		"/token", "/revoke", "/userinfo", "/end_session"}
	var got []string
	for _, ep := range e.Endpoints() {
		got = append(got, ep.Path)
	}
	for _, p := range want {
		if !slices.Contains(got, p) {
			t.Errorf("协议端点少了 %s: %v", p, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("协议端点 %v, 期望 %v", got, want)
	}
}
