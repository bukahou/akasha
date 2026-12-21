package sociallogin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// minimalConfig 能装配的最小配置 (构造不访问网络)。
func minimalConfig() Config {
	return Config{
		PublicURL:   "https://app.example.test",
		Secret:      testSecret,
		Upstreams:   []federation.OIDCUpstream{configUpstream("google")},
		Accounts:    account.NewMemoryStore(),
		AfterSignIn: func(http.ResponseWriter, *http.Request, federation.UpstreamSignIn) {},
		Failed:      func(http.ResponseWriter, *http.Request, federation.UpstreamFailure) {},
	}
}

func configUpstream(name string) federation.OIDCUpstream {
	return federation.OIDCUpstream{Name: name, IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s"}
}

// 配置不完整或不合法: *SetupError, 指明是配置那一步, 原因可按错误认出; 什么都不装配。
func TestNewSocialLogin_配置不完整(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Config)
		want   error
	}{
		"没有 PublicURL":         {func(c *Config) { c.PublicURL = "" }, errNoPublicURL},
		"PublicURL 的协议是大写":     {func(c *Config) { c.PublicURL = "HTTPS://app.example.test" }, federation.ErrOriginScheme},
		"PublicURL 不是 http(s)": {func(c *Config) { c.PublicURL = "ftp://app.example.test" }, federation.ErrOriginScheme},
		"PublicURL 带路径":        {func(c *Config) { c.PublicURL = "https://app.example.test/app" }, federation.ErrOriginShape},
		"PublicURL 带查询串":       {func(c *Config) { c.PublicURL = "https://app.example.test/?x=1" }, federation.ErrOriginShape},
		"前缀不以 / 开头":            {func(c *Config) { c.Mount = "auth" }, errBadMount},
		"前缀以 / 结尾":             {func(c *Config) { c.Mount = "/auth/" }, errBadMount},
		"前缀在 /.well-known 下":   {func(c *Config) { c.Mount = "/.well-known/auth" }, errBadMount},
		"密钥太短":                 {func(c *Config) { c.Secret = strings.Repeat("s", MinSecretBytes-1) }, errShortSecret},
		"没有上游":                 {func(c *Config) { c.Upstreams = nil }, errNoUpstreams},
		"上游重名": {func(c *Config) {
			c.Upstreams = []federation.OIDCUpstream{configUpstream("same"), configUpstream("same")}
		}, errDupUpstream},
		"没有账号存储":         {func(c *Config) { c.Accounts = nil }, errNoAccounts},
		"没有 AfterSignIn": {func(c *Config) { c.AfterSignIn = nil }, errNoAfterSignIn},
		"没有 Failed":      {func(c *Config) { c.Failed = nil }, errNoFailed},
		"近期认证窗口为负": {func(c *Config) {
			c.Deletion = DeletionConfig{Eraser: account.NewMemoryStore(), ReauthWindow: -time.Second}
		}, errNegativeWindow},
		"给了近期认证窗口却没开注销": {func(c *Config) { c.Deletion.ReauthWindow = time.Minute }, errWindowNoEraser},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := minimalConfig()
			tc.mutate(&cfg)
			s, err := NewSocialLogin(cfg)
			var se *SetupError
			if s != nil || !errors.As(err, &se) {
				t.Fatalf("得到 (%v, %v), 期望 *SetupError", s, err)
			}
			if se.Step != stepConfig || !errors.Is(err, tc.want) {
				t.Errorf("步骤 %q、原因 %v; 期望配置那一步的 %v", se.Step, se.Err, tc.want)
			}
		})
	}
	// 几处同时写错: 一次全报出来
	_, err := NewSocialLogin(Config{})
	for _, want := range []error{errNoPublicURL, errShortSecret, errNoUpstreams, errNoAccounts, errNoAfterSignIn, errNoFailed} {
		if !errors.Is(err, want) {
			t.Errorf("空配置的错误里没有 %v: %v", want, err)
		}
	}
	// 对照: 最小配置、开了注销并配了窗口、挂在根下, 都装配得出来
	for name, mutate := range map[string]func(*Config){
		"最小配置": func(*Config) {},
		"开了注销": func(c *Config) {
			c.Deletion = DeletionConfig{Eraser: account.NewMemoryStore(), ReauthWindow: time.Minute}
		},
		"带路径前缀": func(c *Config) { c.Mount = "/a/b" },
		"本机测试":  func(c *Config) { c.PublicURL = "http://127.0.0.1:8080/" },
	} {
		cfg := minimalConfig()
		mutate(&cfg)
		if _, err := NewSocialLogin(cfg); err != nil {
			t.Errorf("对照 %s 装配失败: %v", name, err)
		}
	}
}

// 构造某个上游失败: 指明是哪个上游。
func TestNewSocialLogin_上游构造失败(t *testing.T) {
	noSecret := configUpstream("second")
	noSecret.ClientSecret = ""
	for name, ups := range map[string][]federation.OIDCUpstream{
		"上游名不合法": {configUpstream("google"), configUpstream("Bad/Name")},
		"凭证为空":   {configUpstream("google"), noSecret},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := minimalConfig()
			cfg.Upstreams = ups
			_, err := NewSocialLogin(cfg)
			var se *SetupError
			if !errors.As(err, &se) || se.Step != stepUpstream || se.Upstream != ups[1].Name {
				t.Fatalf("得到 %v, 期望上游 %q 构造失败", err, ups[1].Name)
			}
		})
	}
}

// 按钮: 上游名按名字排序 (返回的是一份新的切片); 挂在根下时端点与按钮地址都在根下。
func TestUpstreamNames_与挂在根下(t *testing.T) {
	cfg := minimalConfig()
	cfg.Upstreams = []federation.OIDCUpstream{configUpstream("zeta"), configUpstream("alpha")}
	s, err := NewSocialLogin(cfg)
	if err != nil {
		t.Fatal(err)
	}
	names := s.UpstreamNames()
	if !slices.Equal(names, []string{"alpha", "zeta"}) {
		t.Fatalf("上游名 %v", names)
	}
	names[0] = "changed"
	if s.UpstreamNames()[0] != "alpha" {
		t.Error("改返回的切片改到了入口里的名单")
	}
	if got := s.StartURL("alpha", "/home"); got != "/federation/alpha/start?next=%2Fhome" {
		t.Errorf("挂在根下的按钮地址 %s", got)
	}
	var checks []string
	for _, c := range s.Readiness() {
		checks = append(checks, c.Name)
	}
	if !slices.Equal(checks, []string{"upstream-zeta", "upstream-alpha"}) {
		t.Errorf("就绪检查项 %v, 期望按配置的顺序", checks)
	}
	mux := http.NewServeMux()
	s.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/federation/nope/start", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("挂在根下的出发端点 (不认识的上游): %d", w.Code)
	}
	if err := s.DiscoverUpstream(t.Context(), "nope"); !errors.Is(err, ErrUnknownUpstream) {
		t.Errorf("取不认识的上游的发现文档: %v", err)
	}
}
