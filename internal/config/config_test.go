package config

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/bukahou/akasha/pkg/idp"
)

// 测试用的占位值, 一眼即假; 盐取 64 个十六进制字符, 与 openssl rand -hex 32 同形。
const (
	testIssuer = "https://akasha.example.com"
	testSalt   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// validEnv 一份能通过全部校验的环境。每个用例在它的副本上改一处,
// 这样失败只可能来自被改的那一项 (阳性对照见 TestLoadConfig_合法配置通过)。
func validEnv() map[string]string {
	return map[string]string{
		"AKASHA_ISSUER":               testIssuer,
		"AKASHA_DB_DSN":               "user:password@tcp(127.0.0.1:3306)/akasha",
		"AKASHA_CLIENTS_FILE":         "./clients.yaml",
		"AKASHA_PAIRWISE_SALT":        testSalt,
		"AKASHA_GOOGLE_CLIENT_ID":     "placeholder-client-id",
		"AKASHA_GOOGLE_CLIENT_SECRET": "placeholder-client-secret",
	}
}

func withEnv(key, value string) map[string]string {
	m := maps.Clone(validEnv())
	m[key] = value
	return m
}

func withoutEnv(key string) map[string]string {
	m := maps.Clone(validEnv())
	delete(m, key)
	return m
}

func TestLoadConfig_合法配置通过(t *testing.T) {
	cfg, err := loadConfigFrom(validEnv())
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if !idp.IssuerIsHTTPS(cfg.Issuer) {
		t.Error("https 的 issuer 被判为非 https —— cookie 的 Secure 与 HSTS 都会因此关掉")
	}
}

// requiredKeys 必填项。测试按这份清单逐项断言, 不从结构体标签推导 ——
// 推导出来的清单与被测代码同源, 标签写漏了测试也跟着漏。
var requiredKeys = []string{
	"AKASHA_ISSUER",
	"AKASHA_DB_DSN",
	"AKASHA_CLIENTS_FILE",
	"AKASHA_PAIRWISE_SALT",
	"AKASHA_GOOGLE_CLIENT_ID",
	"AKASHA_GOOGLE_CLIENT_SECRET",
}

// TestLoadConfig_必填项缺失或为空都被拒 required 只判断变量在不在;
// 变量在但值为空 (例如 source 了一份空模板) 同样必须拒绝启动。
func TestLoadConfig_必填项缺失或为空都被拒(t *testing.T) {
	for _, key := range requiredKeys {
		t.Run(key+" 为空", func(t *testing.T) {
			_, err := loadConfigFrom(withEnv(key, ""))
			var emptyErr env.EmptyVarError
			if !errors.As(err, &emptyErr) || emptyErr.Key != key {
				t.Fatalf("%s 为空却没有报空值错误: %v", key, err)
			}
		})
		t.Run(key+" 缺失", func(t *testing.T) {
			_, err := loadConfigFrom(withoutEnv(key))
			var unsetErr env.VarIsNotSetError
			if !errors.As(err, &unsetErr) || unsetErr.Key != key {
				t.Fatalf("%s 缺失却没有报未设置错误: %v", key, err)
			}
		})
	}
}

// TestLoadConfig_必填项只有空白被拒 只有空格、制表符或换行的值等于没配,
// 必须拒绝启动。盐尤其如此: 40 个空格满足长度要求, 却是一把谁都猜得到的密钥。
func TestLoadConfig_必填项只有空白被拒(t *testing.T) {
	blanks := []string{" ", "\t", "\n", "\r\n", " \t\n ", strings.Repeat(" ", 40)}
	for _, key := range requiredKeys {
		for _, blank := range blanks {
			_, err := loadConfigFrom(withEnv(key, blank))
			var blankErr blankValueError
			if !errors.As(err, &blankErr) || blankErr.Key != key {
				t.Errorf("%s = %q 没有被当成空白拒绝: %v", key, blank, err)
			}
		}
	}
}

// TestLoadConfig_首尾带空白的值照原样使用 对照: 去掉空白后不为空就不拒绝,
// 而且值一个字节都不改 —— 改了盐就等于换了盐, 所有下游的 sub 都会变。
// issuer 不在此列: 它另有格式校验, 带空白本身就不合法。
func TestLoadConfig_首尾带空白的值照原样使用(t *testing.T) {
	loaded := map[string]func(*Config) string{
		"AKASHA_DB_DSN":               func(c *Config) string { return c.DBDSN },
		"AKASHA_CLIENTS_FILE":         func(c *Config) string { return c.ClientsFile },
		"AKASHA_PAIRWISE_SALT":        func(c *Config) string { return c.PairwiseSalt },
		"AKASHA_GOOGLE_CLIENT_ID":     func(c *Config) string { return c.GoogleClientID },
		"AKASHA_GOOGLE_CLIENT_SECRET": func(c *Config) string { return c.GoogleClientSecret },
	}
	for key, value := range loaded {
		padded := " " + validEnv()[key] + "\n"
		cfg, err := loadConfigFrom(withEnv(key, padded))
		if err != nil {
			t.Fatalf("%s 首尾带空白但有内容, 却被拒: %v", key, err)
		}
		if got := value(cfg); got != padded {
			t.Errorf("%s 的值被改动了: 得到 %q, 期望原样 %q", key, got, padded)
		}
	}
}

// TestLoadConfig_非必填项只有空白不归这条检查 对照: 空白检查只管必填项。
// 哪些是必填项由结构体的 env 标签决定; 有默认值的项不在其中。
func TestLoadConfig_非必填项只有空白不归这条检查(t *testing.T) {
	const optionalKey = "AKASHA_SIGNING_KEY_PATH"
	cfg, err := loadConfigFrom(withEnv(optionalKey, " "))
	var blankErr blankValueError
	if errors.As(err, &blankErr) {
		t.Fatalf("%s 不是必填项, 却被空白检查拒绝: %v", optionalKey, err)
	}
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if cfg.SigningKeyPath != " " {
		t.Errorf("%s 的值被改动了: 得到 %q", optionalKey, cfg.SigningKeyPath)
	}
}

// TestLoadConfig_盐长度 盐是 HMAC 密钥, 也是联邦 cookie 密钥的派生源。
// 太短的盐一旦上线就再也换不掉 (换盐 = 全部下游关联失效), 只能在启动时拦。
func TestLoadConfig_盐长度(t *testing.T) {
	cases := []struct {
		name string
		salt string
		ok   bool
	}{
		{"31 字节被拒", strings.Repeat("a", 31), false},
		{"32 字节通过", strings.Repeat("a", 32), true},
		{"64 位十六进制通过", testSalt, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadConfigFrom(withEnv("AKASHA_PAIRWISE_SALT", c.salt))
			if c.ok && err != nil {
				t.Fatalf("应通过却被拒: %v", err)
			}
			if !c.ok && !errors.Is(err, errPairwiseSaltTooShort) {
				t.Fatalf("应因长度不足被拒, 实际: %v", err)
			}
		})
	}
}

// TestLoadConfig_错误信息不带盐的值 启动失败的错误会进日志, 盐不能跟着进去。
func TestLoadConfig_错误信息不带盐的值(t *testing.T) {
	short := "short-salt-must-not-be-logged"
	_, err := loadConfigFrom(withEnv("AKASHA_PAIRWISE_SALT", short))
	if err == nil {
		t.Fatal("过短的盐被放行")
	}
	if strings.Contains(err.Error(), short) {
		t.Fatal("错误信息里出现了盐的值")
	}
}

// TestLoadConfig_issuer格式 issuer 写进每张令牌的 iss, 下游逐字比对;
// 也是发现文档里所有端点地址的前缀。格式不对时启动即失败, 不带着它上线。
func TestLoadConfig_issuer格式(t *testing.T) {
	accepted := []string{
		"https://akasha.example.com",
		"https://akasha.example.com:8443",
		"http://localhost",
		"http://localhost:9100",
		"http://127.0.0.1:9100",
	}
	for _, issuer := range accepted {
		if _, err := loadConfigFrom(withEnv("AKASHA_ISSUER", issuer)); err != nil {
			t.Errorf("合法的 issuer 被拒 %q: %v", issuer, err)
		}
	}

	rejected := map[string]string{
		"https://akasha.example.com/":       "结尾带斜杠, 端点地址会出现双斜杠",
		"https://akasha.example.com/t/":     "路径结尾带斜杠",
		"https://akasha.example.com/tenant": "带路径 (发现文档固定在根下, 身份内核拒绝)",
		"https://akasha.example.com/%41":    "带转义的路径",
		"http://akasha.example.com":         "非本机地址用 http",
		"http://localhost:9100/":            "本机地址结尾带斜杠",
		"http://localhost.example.com":      "形似 localhost 的域名",
		"http://127.0.0.2:9100":             "只放行 127.0.0.1",
		"https://akasha.example.com?x=1":    "带 query",
		"https://akasha.example.com?":       "带空 query",
		"https://akasha.example.com#frag":   "带 fragment",
		"https://akasha.example.com#":       "带空 fragment",
		"https://user@akasha.example.com":   "带用户名部分",
		"akasha.example.com":                "没有 scheme",
		"/issuer":                           "相对地址",
		"ftp://akasha.example.com":          "其他 scheme",
		"HTTPS://akasha.example.com":        "scheme 大小写不规范, 与下游逐字比对时对不上",
		"https:akasha.example.com":          "没有 //",
		"https://":                          "没有主机",
		"https://akasha.example.com/\tpath": "含控制字符",
		"https://akasha.example.com ":       "结尾带空格",
		" https://akasha.example.com":       "开头带空格",
		"https://akasha.example.com/a b":    "中间带空格",
		"https://akasha.example.com:":       "端口为空",
		"http://localhost:":                 "本机地址端口为空",
	}
	for issuer, why := range rejected {
		_, err := loadConfigFrom(withEnv("AKASHA_ISSUER", issuer))
		if !errors.Is(err, errInvalidIssuer) {
			t.Errorf("不合法的 issuer 被放行 (%s) %q: %v", why, issuer, err)
		}
	}
}

// TestLoadConfig_不再读取COOKIE_SECURE cookie 的 Secure 由 issuer 推出。
// 环境里残留这个变量时必须照常启动, 且不能影响结果。
func TestLoadConfig_不再读取COOKIE_SECURE(t *testing.T) {
	for _, v := range []string{"true", "false", "not-a-bool"} {
		cfg, err := loadConfigFrom(withEnv("AKASHA_COOKIE_SECURE", v))
		if err != nil {
			t.Fatalf("环境里留着 AKASHA_COOKIE_SECURE=%s 时启动失败: %v", v, err)
		}
		if !idp.IssuerIsHTTPS(cfg.Issuer) {
			t.Errorf("AKASHA_COOKIE_SECURE=%s 改变了 https 判定", v)
		}
	}
}

func TestIssuerIsHTTPS(t *testing.T) {
	cases := map[string]bool{
		"https://akasha.example.com": true,
		"http://localhost:9100":      false,
		"http://127.0.0.1:9100":      false,
	}
	for issuer, want := range cases {
		cfg, err := loadConfigFrom(withEnv("AKASHA_ISSUER", issuer))
		if err != nil {
			t.Fatalf("%q: %v", issuer, err)
		}
		if got := idp.IssuerIsHTTPS(cfg.Issuer); got != want {
			t.Errorf("%q: IssuerIsHTTPS = %v, 期望 %v", issuer, got, want)
		}
	}
}

// TestLoadConfig_refresh总寿命 默认 90 天; 0 或负数拒绝启动 (那会让每次刷新都被拒)。
func TestLoadConfig_refresh总寿命(t *testing.T) {
	cfg, err := loadConfigFrom(validEnv())
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if cfg.RefreshMaxLifetime != 90*24*time.Hour {
		t.Errorf("默认总寿命 = %v, 期望 90 天", cfg.RefreshMaxLifetime)
	}
	for _, v := range []string{"0s", "-1h"} {
		if _, err := loadConfigFrom(withEnv("AKASHA_REFRESH_MAX_LIFETIME", v)); !errors.Is(err, errRefreshMaxLifetime) {
			t.Errorf("总寿命 %s: 返回 %v, 期望 errRefreshMaxLifetime", v, err)
		}
	}
	// 对照: 合法的取值照用
	if cfg, err := loadConfigFrom(withEnv("AKASHA_REFRESH_MAX_LIFETIME", "720h")); err != nil || cfg.RefreshMaxLifetime != 720*time.Hour {
		t.Errorf("总寿命 720h: (%v, %v), 期望照用", cfg, err)
	}
}

// TestLoadConfig_部署者信息 名称与联系邮箱都可选、没有默认值; 配了就要合格, 写错拒绝启动
// (不静默当成没配)。错误信息不带值。
func TestLoadConfig_部署者信息(t *testing.T) {
	cfg, err := loadConfigFrom(validEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OperatorName != "" || cfg.OperatorContactEmail != "" {
		t.Errorf("没配却有值: %q %q", cfg.OperatorName, cfg.OperatorContactEmail)
	}

	env := validEnv()
	env["AKASHA_OPERATOR_NAME"] = "Example Org"
	env["AKASHA_OPERATOR_CONTACT_EMAIL"] = "contact@example.test"
	cfg, err = loadConfigFrom(env)
	if err != nil {
		t.Fatalf("合法的部署者信息被拒: %v", err)
	}
	if cfg.OperatorName != "Example Org" || cfg.OperatorContactEmail != "contact@example.test" {
		t.Errorf("读到的值不对: %q %q", cfg.OperatorName, cfg.OperatorContactEmail)
	}

	for _, bad := range []string{
		"not-an-email",
		"contact@",
		"Example <contact@example.test>", // 带显示名: 页面上要的是地址本身
		"<contact@example.test>",
		" contact@example.test",
		"contact@example.test, other@example.test",
		"contact@example.test\n",
	} {
		_, err := loadConfigFrom(withEnv("AKASHA_OPERATOR_CONTACT_EMAIL", bad))
		if err == nil {
			t.Errorf("邮箱 %q 没被拒", bad)
			continue
		}
		if !strings.Contains(err.Error(), "AKASHA_OPERATOR_CONTACT_EMAIL") || strings.Contains(err.Error(), "example.test") {
			t.Errorf("邮箱 %q 的错误信息应只带变量名: %v", bad, err)
		}
	}
	for _, bad := range []string{" ", "\t", "Example\nOrg", "Example\x00Org"} {
		if _, err := loadConfigFrom(withEnv("AKASHA_OPERATOR_NAME", bad)); err == nil || !strings.Contains(err.Error(), "AKASHA_OPERATOR_NAME") {
			t.Errorf("名称 %q 应被拒: %v", bad, err)
		}
	}
}
