package client

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// devBcrypt 测试用哈希 (bcrypt("x"), cost 10) —— 只求格式合法, 无真实意义。
const devBcrypt = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const validYAML = `
clients:
  - client_id: app1
    client_type: confidential
    name: "应用一"
    secret_hash: "` + devBcrypt + `"
    redirect_uris:
      - https://app1.example/cb
    post_logout_redirect_uris:
      - https://app1.example/
  - client_id: cli1
    client_type: public
    name: "CLI"
    redirect_uris:
      - http://127.0.0.1:0/callback
`

func TestLoadFile_合法文件(t *testing.T) {
	r, err := NewRegistryFromFile(writeYAML(t, validYAML))
	if err != nil {
		t.Fatalf("合法文件被拒: %v", err)
	}
	c, err := r.FindByClientID(t.Context(), "app1")
	if err != nil || c.Name != "应用一" {
		t.Fatalf("app1 查找失败: %v %+v", err, c)
	}
	if err := c.ValidateRedirectURI("https://app1.example/cb"); err != nil {
		t.Errorf("白名单内地址被拒: %v", err)
	}
	if err := c.ValidateRedirectURI("https://evil.example/cb"); err == nil {
		t.Error("白名单外地址被放行")
	}
	if _, err := r.FindByClientID(t.Context(), "ghost"); err == nil {
		t.Error("未注册 client 被找到")
	}
}

// TestLoadFile_坏文件全家桶 每条校验规则各一个反例。
// 用 errors.Is 断言是哪一条规则拒绝的 —— 文件因为别的原因被拒, 这条规则
// 有没有生效就没被测到。
func TestLoadFile_坏文件全家桶(t *testing.T) {
	cases := []struct {
		name, yaml string
		wantErr    error
	}{
		{"文件不存在时报读取错误", "", fs.ErrNotExist},
		{"空注册表被拒", "clients: []", errNoClients},
		{"client_id 为空", `
clients:
  - client_id: ""
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb"]`, errEmptyClientID},
		{"client_type 非枚举", `
clients:
  - client_id: a
    client_type: internal
    name: x
    redirect_uris: ["https://a.example/cb"]`, errInvalidClientType},
		{"name 为空", `
clients:
  - client_id: a
    client_type: public
    name: ""
    redirect_uris: ["https://a.example/cb"]`, errEmptyName},
		{"confidential 缺 secret_hash", `
clients:
  - client_id: a
    client_type: confidential
    name: x
    redirect_uris: ["https://a.example/cb"]`, errMissingSecretHash},
		{"⭐ 明文被当成哈希粘进来", `
clients:
  - client_id: a
    client_type: confidential
    name: x
    secret_hash: "my-plaintext-secret-oops"
    redirect_uris: ["https://a.example/cb"]`, errSecretHashFormat},
		{"public 带了 secret_hash", `
clients:
  - client_id: a
    client_type: public
    name: x
    secret_hash: "` + devBcrypt + `"
    redirect_uris: ["https://a.example/cb"]`, errPublicWithSecret},
		{"redirect_uris 为空", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: []`, errNoRedirectURIs},
		{"相对路径回调", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["/callback"]`, errURINotAbsolute},
		{"回调带 fragment", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb#frag"]`, errURIHasFragment},
		{"client_id 重复", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb"]
  - client_id: a
    client_type: public
    name: y
    redirect_uris: ["https://b.example/cb"]`, errDuplicateClientID},
		{"⭐ 字段名笔误被拒而非静默丢弃", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uri: ["https://a.example/cb"]`, nil}, // 未知字段: 由 yaml 库报 *yaml.TypeError, 见下
		{"同一个字段写了两次", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb"]
    redirect_uris: ["https://evil.example/cb"]`, nil}, // 后一个不能悄悄盖掉前一个
		{"字段类型不对", `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: "https://a.example/cb"`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nonexistent", "clients.yaml")
			if c.yaml != "" {
				path = writeYAML(t, c.yaml)
			}
			_, err := NewRegistryFromFile(path)
			if err == nil {
				t.Fatalf("坏文件被放行")
			}
			if c.wantErr == nil {
				var typeErr *yaml.TypeError
				if !errors.As(err, &typeErr) {
					t.Errorf("期望 yaml 的字段错误 (*yaml.TypeError), 实际: %v", err)
				}
				return
			}
			if !errors.Is(err, c.wantErr) {
				t.Errorf("期望被「%v」拒绝, 实际: %v", c.wantErr, err)
			}
		})
	}
}

// TestLoadFile_对照 上面每个反例都只改了一处; 改之前的同形文件必须能加载,
// 否则反例被拒可能只是因为别的地方本来就不合法。
func TestLoadFile_对照(t *testing.T) {
	for name, body := range map[string]string{
		"public": oneClientYAML("https://a.example/cb", ""),
		"confidential": `
clients:
  - client_id: a
    client_type: confidential
    name: x
    secret_hash: "` + devBcrypt + `"
    redirect_uris: ["https://a.example/cb"]`,
		"两个不同的 client_id": `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb"]
  - client_id: b
    client_type: public
    name: y
    redirect_uris: ["https://b.example/cb"]`,
	} {
		if _, err := NewRegistryFromFile(writeYAML(t, body)); err != nil {
			t.Errorf("%s: 合法文件被拒: %v", name, err)
		}
	}
}

// oneClientYAML 只有一条 public client 的注册表, 回调与登出地址由用例给出。
func oneClientYAML(redirectURI, postLogoutURI string) string {
	body := `
clients:
  - client_id: a
    client_type: public
    name: x
    redirect_uris: ["` + redirectURI + `"]`
	if postLogoutURI != "" {
		body += `
    post_logout_redirect_uris: ["` + postLogoutURI + `"]`
	}
	return body
}

// TestLoadFile_回调地址协议 非本机地址只收 https。
//
// http 回调让授权码走明文; javascript: / data: 这类地址根本不是回调。
// 本机地址 (localhost / 127.0.0.1 / [::1]) 只有本机进程能监听, 允许 http ——
// 桌面应用、CLI 与本地开发都靠它。
func TestLoadFile_回调地址协议(t *testing.T) {
	accepted := []string{
		"https://app.example/cb",
		"https://app.example:8443/cb",
		"http://127.0.0.1:0/callback",
		"http://[::1]:0/callback",
		"http://localhost:8899/callback",
		"http://localhost:3399/",
		"https://localhost/cb",
	}
	for _, uri := range accepted {
		if _, err := NewRegistryFromFile(writeYAML(t, oneClientYAML(uri, ""))); err != nil {
			t.Errorf("redirect_uris 合法地址被拒 %q: %v", uri, err)
		}
		if _, err := NewRegistryFromFile(writeYAML(t, oneClientYAML("https://app.example/cb", uri))); err != nil {
			t.Errorf("post_logout_redirect_uris 合法地址被拒 %q: %v", uri, err)
		}
	}

	rejected := map[string]string{
		"http://app.example/cb":           "非本机地址用 http",
		"http://localhost.example.com/cb": "形似 localhost 的域名",
		"http://127.0.0.1.example.com/cb": "形似本机 IP 的域名",
		"javascript://app.example/%0a1":   "javascript 伪协议",
		"data:text/html,x":                "data 协议",
		"ftp://app.example/cb":            "其他协议",
		"com.example.app:/callback":       "自定义协议",
		"HTTP://app.example/cb":           "大写的 http 同样是 http",
	}
	for uri, why := range rejected {
		_, err := NewRegistryFromFile(writeYAML(t, oneClientYAML(uri, "")))
		if !errors.Is(err, errInsecureURIScheme) {
			t.Errorf("redirect_uris 放行了 (%s) %q: %v", why, uri, err)
		}
		_, err = NewRegistryFromFile(writeYAML(t, oneClientYAML("https://app.example/cb", uri)))
		if !errors.Is(err, errInsecureURIScheme) {
			t.Errorf("post_logout_redirect_uris 放行了 (%s) %q: %v", why, uri, err)
		}
	}
}

// TestLoadFile_回调地址须带主机 协议合法但没有主机的地址同样拒绝。
func TestLoadFile_回调地址须带主机(t *testing.T) {
	for _, uri := range []string{"https:///cb", "https:cb"} {
		_, err := NewRegistryFromFile(writeYAML(t, oneClientYAML(uri, "")))
		if !errors.Is(err, errURIMissingHost) {
			t.Errorf("redirect_uris 放行了没有主机的地址 %q: %v", uri, err)
		}
		_, err = NewRegistryFromFile(writeYAML(t, oneClientYAML("https://app.example/cb", uri)))
		if !errors.Is(err, errURIMissingHost) {
			t.Errorf("post_logout_redirect_uris 放行了没有主机的地址 %q: %v", uri, err)
		}
	}
	// 阳性对照: 带主机的同形地址通过
	if _, err := NewRegistryFromFile(writeYAML(t, oneClientYAML("https://app.example/cb", ""))); err != nil {
		t.Errorf("带主机的地址被拒: %v", err)
	}
}

// TestLoadFile_公开客户端认证语义 加载出来的 Registry 行为与旧 DB 版一致。
func TestLoadFile_公开客户端认证语义(t *testing.T) {
	r, err := NewRegistryFromFile(writeYAML(t, validYAML))
	if err != nil {
		t.Fatal(err)
	}
	find := func(id string) *Client {
		c, err := r.FindByClientID(t.Context(), id)
		if err != nil {
			t.Fatalf("%s 应当已登记: %v", id, err)
		}
		return c
	}
	if err := find("cli1").VerifySecret(""); err != nil {
		t.Errorf("public 无 secret 应通过: %v", err)
	}
	if err := find("cli1").VerifySecret("sneaky"); err == nil {
		t.Error("public 带 secret 应被拒")
	}
	if err := find("app1").VerifySecret("wrong"); err == nil {
		t.Error("confidential 错 secret 应被拒")
	}
}

// TestIsBcryptHash secret_hash 的格式检查就是 bcrypt 读哈希的那一步: 明文与 bcrypt 读不了的
// 哈希被拒, 三种版本前缀的合法哈希都收。
func TestIsBcryptHash(t *testing.T) {
	body := devBcrypt[len("$2a$10$"):] // 53 个字符的盐与哈希
	for _, h := range []string{devBcrypt, "$2b$10$" + body, "$2y$10$" + body, "$2a$04$" + body, "$2a$31$" + body} {
		if !isBcryptHash(h) {
			t.Errorf("合法的 bcrypt 哈希被拒: %q", h)
		}
	}
	for name, h := range map[string]string{
		"明文":         "my-plaintext-secret-oops",
		"64 位十六进制明文": strings.Repeat("ab", 32),
		"截短了一个字符":    devBcrypt[:len(devBcrypt)-2],
		"cost 太小":    "$2a$03$" + body,
		"cost 太大":    "$2a$32$" + body,
		"cost 不是数字":  "$2a$1x$" + body,
		"版本太新":       "$3a$10$" + body,
		"不以 $ 开头":    "x2a$10$" + body + "x",
	} {
		if isBcryptHash(h) {
			t.Errorf("%s: 被当成了 bcrypt 哈希: %q", name, h)
		}
	}
}

// 回调地址超过库里的列宽: 加载时就拒绝, 不等用户登录完、签授权码时才写不进库。
func TestNewRegistryFromFile_回调太长(t *testing.T) {
	load := func(length int) error {
		uri := "https://app.example.test/"
		uri += strings.Repeat("c", length-len(uri))
		path := filepath.Join(t.TempDir(), "clients.yaml")
		body := "clients:\n  - client_id: a\n    client_type: public\n    name: A\n    redirect_uris: [\"" + uri + "\"]\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := NewRegistryFromFile(path)
		return err
	}
	if err := load(MaxRedirectURILength); err != nil {
		t.Errorf("正好到上限: %v", err)
	}
	if err := load(MaxRedirectURILength + 1); !errors.Is(err, errRedirectURITooLong) {
		t.Errorf("超过一个字节: %v", err)
	}
}
