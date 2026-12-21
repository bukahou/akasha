package federation

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// testHost 构造上游时由入口补上的参数 (测试用, 不是任何环境的值)。
func testHost() HostSettings {
	return HostSettings{Issuer: "https://app.example.test", Mount: "/auth", CookieSecret: testCookieSecret,
		SafeNext: func(string) bool { return true }}
}

func testOIDCUpstream(name string) OIDCUpstream {
	return OIDCUpstream{Name: name, IssuerURL: "https://upstream.example.test", ClientID: "c", ClientSecret: "s"}
}

// 构造出的上游按配置的顺序 (就绪检查项、后台任务按它), 注册表按名字查得到、名字排好序 (按钮按它)。
func TestBuildUpstreams_顺序与注册表(t *testing.T) {
	providers, registry, err := BuildUpstreams([]OIDCUpstream{testOIDCUpstream("zeta"), testOIDCUpstream("alpha")}, testHost())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range providers {
		names = append(names, p.Name())
	}
	if !slices.Equal(names, []string{"zeta", "alpha"}) {
		t.Errorf("上游的顺序 %v, 期望与配置相同", names)
	}
	if got := registry.Names(); !slices.Equal(got, []string{"alpha", "zeta"}) {
		t.Errorf("注册表的名字 %v", got)
	}
	if p, err := registry.Lookup("alpha"); err != nil || p != providers[1] {
		t.Errorf("注册表查不到构造出的上游: %v", err)
	}
	if providers, registry, err := BuildUpstreams(nil, testHost()); err != nil || len(providers) != 0 || len(registry.Names()) != 0 {
		t.Errorf("没有上游: (%v, %v, %v)", providers, registry, err)
	}
}

// 某个上游构造失败 (名字不合法、凭证为空、与前面的重名): 错误里是它的名字, 原因原样可取。
func TestBuildUpstreams_失败指名是哪个上游(t *testing.T) {
	noSecret := testOIDCUpstream("second")
	noSecret.ClientSecret = ""
	cases := map[string]struct {
		upstreams []OIDCUpstream
		want      string
		cause     error
	}{
		"名字不合法": {[]OIDCUpstream{testOIDCUpstream("ok"), testOIDCUpstream("Bad/Name")}, "Bad/Name", errUpstreamName},
		"凭证为空":  {[]OIDCUpstream{testOIDCUpstream("first"), noSecret}, "second", nil},
		"重名":    {[]OIDCUpstream{testOIDCUpstream("same"), testOIDCUpstream("other"), testOIDCUpstream("same")}, "same", errDuplicateUpstream},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			providers, registry, err := BuildUpstreams(tc.upstreams, testHost())
			var ue *UpstreamSetupError
			if providers != nil || registry != nil || !errors.As(err, &ue) {
				t.Fatalf("得到 (%v, %v, %v), 期望 *UpstreamSetupError", providers, registry, err)
			}
			if ue.Upstream != tc.want || (tc.cause != nil && !errors.Is(err, tc.cause)) {
				t.Errorf("上游 %q、原因 %v; 期望 %q、%v", ue.Upstream, ue.Err, tc.want, tc.cause)
			}
		})
	}
}

func TestDuplicateUpstreamNames(t *testing.T) {
	ups := func(names ...string) []OIDCUpstream {
		var out []OIDCUpstream
		for _, n := range names {
			out = append(out, testOIDCUpstream(n))
		}
		return out
	}
	for _, tc := range []struct {
		in   []OIDCUpstream
		want []string
	}{
		{nil, nil},
		{ups("a", "b"), nil},
		{ups("a", "b", "a"), []string{"a"}},
		{ups("a", "a", "b", "a", "b"), []string{"a", "a", "b"}},
	} {
		if got := DuplicateUpstreamNames(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("%v: 得到 %v, 期望 %v", tc.in, got, tc.want)
		}
	}
}

// 按名字取一次发现文档: 认识的去取 (取到之后就绪), 不认识的名字 → ErrUnknownUpstream。
func TestDiscoverUpstream(t *testing.T) {
	up := newFakeUpstream(t)
	spec := OIDCUpstream{Name: "fake", IssuerURL: up.srv.URL, ClientID: fakeUpstreamClientID, ClientSecret: "client-secret-not-real"}
	providers, _, err := BuildUpstreams([]OIDCUpstream{spec}, testHost())
	if err != nil {
		t.Fatal(err)
	}
	if err := DiscoverUpstream(t.Context(), providers, "nope"); !errors.Is(err, ErrUnknownUpstream) {
		t.Errorf("不认识的名字: %v", err)
	}
	if err := providers[0].Ready(); !errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("取发现文档之前应未就绪: %v", err)
	}
	if err := DiscoverUpstream(context.Background(), providers, "fake"); err != nil {
		t.Fatal(err)
	}
	if err := providers[0].Ready(); err != nil {
		t.Errorf("取到发现文档之后应就绪: %v", err)
	}
}

func TestValidMount(t *testing.T) {
	for mount, want := range map[string]bool{
		"": true, "/auth": true, "/a/b": true, "/a-b.c_d~e": true,
		"auth": false, "/auth/": false, "/a//b": false, "/": false, "/auth?x": false, "/a b": false,
		"/.well-known": false, "/.well-known/x": false,
	} {
		if got := ValidMount(mount); got != want {
			t.Errorf("ValidMount(%q) = %v, 期望 %v", mount, got, want)
		}
	}
}

func TestCheckOrigin(t *testing.T) {
	for origin, want := range map[string]error{
		"https://app.example.test":       nil,
		"https://app.example.test/":      nil,
		"http://127.0.0.1:8080":          nil,
		"HTTPS://app.example.test":       ErrOriginScheme,
		"Https://app.example.test":       ErrOriginScheme,
		"ftp://app.example.test":         ErrOriginScheme,
		"app.example.test":               ErrOriginScheme,
		"https://":                       ErrOriginShape,
		"https://app.example.test/x":     ErrOriginShape,
		"https://app.example.test/?a=b":  ErrOriginShape,
		"https://app.example.test/#frag": ErrOriginShape,
	} {
		if got := CheckOrigin(origin); !errors.Is(got, want) || (want == nil && got != nil) {
			t.Errorf("CheckOrigin(%q) = %v, 期望 %v", origin, got, want)
		}
	}
	if OriginIsHTTPS("http://app.example.test") || !OriginIsHTTPS("https://app.example.test") {
		t.Error("OriginIsHTTPS 只认 https://")
	}
}
