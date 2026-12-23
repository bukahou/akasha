package resource

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testLanguages = []string{"zh-CN", "ja", "en"}

func isTestClient(id string) bool { return id == "example-app" || id == "other-app" }

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resources.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, body string) (*Registry, error) {
	t.Helper()
	return NewRegistryFromFile(writeFile(t, body), LoadOptions{IsClient: isTestClient, Languages: testLanguages})
}

const validResources = `
resources:
  - resource: https://api.example.test/mcp
    name: "Example API"
    sector: example-app
    access_token_ttl: 30m
    scopes:
      - name: example.read
        description:
          zh-CN: "读取数据"
          en: "Read your data"
      - name: example.write
  - resource: http://127.0.0.1:8090/mcp
    name: "Local API"
    sector: other-app
`

func TestLoadFile_合法文件(t *testing.T) {
	reg, err := load(t, validResources)
	if err != nil {
		t.Fatalf("合法文件被拒: %v", err)
	}
	if reg.Size() != 2 {
		t.Errorf("Size = %d, 期望 2", reg.Size())
	}
	res, err := reg.FindResource("https://api.example.test/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if res.Sector != "example-app" || res.AccessTokenTTL != 30*time.Minute || len(res.Scopes) != 2 {
		t.Errorf("解析结果不对: %+v", res)
	}
	local, err := reg.FindResource("http://127.0.0.1:8090/mcp")
	if err != nil || local.AccessTokenTTL != DefaultAccessTokenTTL {
		t.Errorf("不写时长时应取默认 %s: %+v %v", DefaultAccessTokenTTL, local, err)
	}
}

// TestFindResource_逐字比对 请求里的 resource 与登记逐字相同才算: 不做任何归一。
func TestFindResource_逐字比对(t *testing.T) {
	reg, err := load(t, validResources)
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{
		"https://api.example.test/mcp/",
		"https://API.example.test/mcp",
		"https://api.example.test/mcp?x=1",
		"https://api.example.test:443/mcp",
		"http://api.example.test/mcp",
		"https://api.example.test",
		"",
	} {
		if _, err := reg.FindResource(uri); !errors.Is(err, ErrNotRegistered) {
			t.Errorf("%q 被当成登记过的资源", uri)
		}
	}
	if _, err := NewEmptyRegistry().FindResource("https://api.example.test/mcp"); !errors.Is(err, ErrNotRegistered) {
		t.Error("空登记里查到了资源")
	}
}

func TestLoadFile_各条校验(t *testing.T) {
	one := func(fields string) string {
		return "resources:\n  - " + strings.TrimPrefix(strings.ReplaceAll(fields, "\n", "\n    "), "    ")
	}
	base := "resource: https://api.example.test/mcp\nname: A\nsector: example-app\n"
	cases := []struct {
		name, body string
		want       error
	}{
		{"空列表", "resources: []\n", errNoResources},
		{"不是 https", one("resource: http://api.example.test/mcp\nname: A\nsector: example-app\n"), errInvalidURI},
		{"相对地址", one("resource: /mcp\nname: A\nsector: example-app\n"), errInvalidURI},
		{"带 fragment", one("resource: https://api.example.test/mcp#x\nname: A\nsector: example-app\n"), errInvalidURI},
		{"带 query", one("resource: https://api.example.test/mcp?x=1\nname: A\nsector: example-app\n"), errInvalidURI},
		{"带用户名", one("resource: https://u@api.example.test/mcp\nname: A\nsector: example-app\n"), errInvalidURI},
		{"没有主机", one("resource: https:///mcp\nname: A\nsector: example-app\n"), errInvalidURI},
		{"太长", one("resource: https://api.example.test/" + strings.Repeat("a", 600) + "\nname: A\nsector: example-app\n"), errURITooLong},
		{"没有名字", one("resource: https://api.example.test/mcp\nname: \" \"\nsector: example-app\n"), errEmptyName},
		{"sector 不是登记过的客户端", one("resource: https://api.example.test/mcp\nname: A\nsector: ghost\n"), errUnknownSector},
		{"sector 为空", one("resource: https://api.example.test/mcp\nname: A\n"), errUnknownSector},
		{"时长为负", one(base + "access_token_ttl: -1m\n"), errInvalidTTL},
		{"时长不到 1 秒", one(base + "access_token_ttl: 999ms\n"), errInvalidTTL},
		{"时长超上限", one(base + "access_token_ttl: 25h\n"), errInvalidTTL},
		{"scope 含空格", one(base + "scopes:\n  - name: \"a b\"\n"), errInvalidScopeName},
		{"scope 为空", one(base + "scopes:\n  - name: \"\"\n"), errInvalidScopeName},
		{"scope 是身份范围", one(base + "scopes:\n  - name: openid\n"), errReservedScope},
		{"scope 是 offline_access", one(base + "scopes:\n  - name: offline_access\n"), errReservedScope},
		{"scope 重复", one(base + "scopes:\n  - name: a\n  - name: a\n"), errDuplicateScope},
		{"说明的语言不支持", one(base + "scopes:\n  - name: a\n    description:\n      fr: lire\n"), errUnknownLanguage},
		{"说明是空串", one(base + "scopes:\n  - name: a\n    description:\n      en: \"\"\n"), errEmptyDescription},
		{"范围连起来超过 255 字节", one(base + "scopes:\n  - name: " + strings.Repeat("a", 128) + "\n  - name: " + strings.Repeat("b", 127) + "\n"), errScopesTooLong},
	}
	for _, c := range cases {
		if _, err := load(t, c.body); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, 期望 %v", c.name, err, c.want)
		}
	}
	// 对照: 基础那一条本身合法; 范围连起来正好 255 字节也合法
	if _, err := load(t, one(base)); err != nil {
		t.Errorf("基础条目被拒: %v", err)
	}
	if _, err := load(t, one(base+"scopes:\n  - name: "+strings.Repeat("a", 127)+"\n  - name: "+strings.Repeat("b", 127)+"\n")); err != nil {
		t.Errorf("255 字节的范围被拒: %v", err)
	}

	for name, body := range map[string]string{
		"未知字段 (笔误)":   one(base + "sectr: example-app\n"),
		"resource 重复": validResources + "  - resource: https://api.example.test/mcp\n    name: B\n    sector: example-app\n",
		"不是 yaml":     "resources: [",
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: 被接受了", name)
		}
	}
}

func TestGrantScope(t *testing.T) {
	res := &Resource{Scopes: []Scope{{Name: "r.read"}, {Name: "r.write"}}}
	cases := map[string]string{
		"r.write r.read":        "r.read r.write", // 按登记顺序
		"r.read":                "r.read",
		"openid r.read":         "r.read", // 身份范围忽略
		"offline_access":        "r.read r.write",
		"":                      "r.read r.write", // 不带 scope 给全部
		"unknown other":         "r.read r.write",
		"r.read r.read":         "r.read",
		"r.readx r.read-suffix": "r.read r.write", // 子串不算命中
	}
	for req, want := range cases {
		if got := res.GrantScope(req); got != want {
			t.Errorf("GrantScope(%q) = %q, 期望 %q", req, got, want)
		}
	}
	if got := (&Resource{}).GrantScope("anything"); got != "" {
		t.Errorf("没登记范围的资源给出了 %q", got)
	}
}

// TestRetainScope 刷新只能缩小授权: 登记里删掉的范围去掉, 一个不剩时为空而不是全部。
func TestRetainScope(t *testing.T) {
	res := &Resource{Scopes: []Scope{{Name: "r.read"}, {Name: "r.write"}}}
	cases := map[string]string{
		"r.read r.write": "r.read r.write",
		"r.write":        "r.write",
		"r.gone r.read":  "r.read",
		"r.gone":         "",
		"":               "",
	}
	for granted, want := range cases {
		if got := res.RetainScope(granted); got != want {
			t.Errorf("RetainScope(%q) = %q, 期望 %q", granted, got, want)
		}
	}
}
