package clientmeta

import (
	"errors"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/client"
)

func mustPrefixes(t *testing.T, raw ...string) TrustedPrefixes {
	t.Helper()
	tp, err := ParseTrustedPrefixes(raw)
	if err != nil {
		t.Fatalf("前缀被拒: %v", err)
	}
	return tp
}

// TestParseTrustedPrefixes 写错的前缀拒绝启动; 空列表 = 功能关着。
func TestParseTrustedPrefixes(t *testing.T) {
	for _, ok := range [][]string{
		{"https://client.example.test/oauth/"},
		{"https://client.example.test/"},
		{"https://client.example.test/oauth/doc.json"},
		{"https://client.example.test:8443/oauth/", " https://other.example.test/a/ "},
		{"https://[2001:db8::1]/oauth/"},
	} {
		if _, err := ParseTrustedPrefixes(ok); err != nil {
			t.Errorf("合格的前缀被拒 %q: %v", ok, err)
		}
	}
	bad := map[string]error{
		"http://client.example.test/oauth/":         errNotHTTPS,
		"HTTPS://client.example.test/oauth/":        errNotHTTPS,
		"client.example.test/oauth/":                errNotHTTPS,
		"https://client.example.test/oauth/?x=1":    errHasQuery,
		"https://client.example.test/oauth/?":       errHasQuery,
		"https://client.example.test/oauth/#x":      errHasFragment,
		"https://client.example.test/oauth/#":       errHasFragment,
		"https://user@client.example.test/oauth/":   errHasUserinfo,
		"https://u:p@client.example.test/oauth/":    errHasUserinfo,
		"https://Client.example.test/oauth/":        errBadHost,
		"https://client.example.test./oauth/":       errBadHost,
		"https://client.example.test:/oauth/":       errBadHost,
		"https://client.example.test:44a/oauth/":    errBadHost,
		"https://client.example.test":               errNoPath,
		"https://client.example.test/oa%2Fth/":      errBadPathChar,
		"https://client.example.test/o\\auth/":      errBadPathChar,
		"https://client.example.test/o auth/":       errBadPathChar,
		"https://client.example.test/../oauth/":     errDotSegment,
		"https://client.example.test/oauth/./":      errDotSegment,
		"https://client.example.test/oauth;v=1/":    errBadPathChar,
		"https://client.example.test//oauth/":       errEmptySegment,
		"https://client.example.test/" + longPath(): errTooLong,
	}
	for raw, want := range bad {
		if _, err := ParseTrustedPrefixes([]string{raw}); !errors.Is(err, want) {
			t.Errorf("前缀 %q 返回 %v, 期望 %v", raw, err, want)
		}
	}
	if _, err := ParseTrustedPrefixes([]string{"https://a.example.test/x/", "https://a.example.test/x/"}); !errors.Is(err, errDuplicatePrefix) {
		t.Errorf("重复的前缀返回 %v", err)
	}
	tp, err := ParseTrustedPrefixes(nil)
	if err != nil || tp.Enabled() {
		t.Errorf("空列表应为功能关着: %v %v", err, tp.Enabled())
	}
	if tp, _ := ParseTrustedPrefixes([]string{"", "  "}); tp.Enabled() {
		t.Error("只有空白的列表被当成开着")
	}
}

func longPath() string { return strings.Repeat("a", client.MaxClientIDLength) }

// TestCovers ⭐ 前缀按解析后的各部分比: 主机 (含端口) 逐字, 路径按段; 不比字符串开头。
func TestCovers(t *testing.T) {
	tp := mustPrefixes(t, "https://client.example.test/oauth/")
	covered := []string{
		"https://client.example.test/oauth/doc",
		"https://client.example.test/oauth/doc.json",
		"https://client.example.test/oauth/a/b",
		"https://client.example.test/oauth/doc-metadata_v1~x",
	}
	for _, id := range covered {
		if !tp.Covers(id) {
			t.Errorf("前缀下的网址没被认: %s", id)
		}
	}
	notCovered := map[string]string{
		"https://client.example.test/oauth-evil/x":                     "路径段前缀相同而段不同",
		"https://client.example.test/oauthx":                           "字符串前缀相同",
		"https://client.example.test/oauth":                            "目录本身",
		"https://client.example.test/oauth/":                           "目录本身带斜杠",
		"https://client.example.test.evil.example.test/oauth/x":        "主机后缀冒充",
		"https://evil.example.test/client.example.test/oauth/x":        "主机放进路径",
		"https://client.example.test@evil.example.test/oauth/x":        "用户名冒充主机",
		"https://trusted@client.example.test/oauth/x":                  "带用户名",
		"https://client.example.test:8443/oauth/x":                     "不同端口",
		"https://client.example.test:443/oauth/x":                      "写明默认端口也算不同",
		"https://CLIENT.example.test/oauth/x":                          "主机大小写",
		"https://client.EXAMPLE.test/oauth/x":                          "主机部分大写",
		"http://client.example.test/oauth/x":                           "http",
		"HTTPS://client.example.test/oauth/x":                          "协议大写",
		"https://client.example.test/oauth/../evil/x":                  "路径里的 ..",
		"https://client.example.test/oauth/./x":                        "路径里的 .",
		"https://client.example.test/oauth/..":                         "以 .. 结尾",
		"https://client.example.test/oauth/%2e%2e/evil":                "编码过的点",
		"https://client.example.test/oauth/..%2Fevil":                  "编码过的斜杠",
		"https://client.example.test/oauth%2Fx":                        "编码过的斜杠拼出前缀",
		"https://client.example.test/oauth/x%2F..%2F..%2Fevil":         "编码过的斜杠与点",
		"https://client.example.test/oauth\\x":                         "反斜杠",
		"https://client.example.test/oauth//x":                         "空段",
		"https://client.example.test/oauth/x?y=1":                      "带查询串",
		"https://client.example.test/oauth/x#y":                        "带 fragment",
		"https://client.example.test/oauth/x　":                         "非 ASCII",
		"https://client.example.test./oauth/x":                         "主机结尾带点",
		"":                                                             "空串",
		"example-app":                                                  "普通的 client_id",
		"https://client.example.test/oauth/" + longPath():              "超过列宽",
		"https:/client.example.test/oauth/x":                           "少一个斜杠",
		"https://client.example.test/OAUTH/x":                          "路径大小写",
		"https://[::1]/oauth/x":                                        "IP 字面量 (主机不同)",
		"https://client.example.test%2Eevil.example.test/oauth/x":      "主机里的编码",
		"https://client.example.test\\@evil.example.test/oauth/x":      "反斜杠加用户名",
		"https://client.example.test/oauth/x/../../evil/oauth/x":       "先进后出",
		"https://client.example.test/oauth/x;/../../evil":              "分号后的 ..",
		"https://evil.example.test/?https://client.example.test/oauth": "查询串里放前缀",
	}
	for id, why := range notCovered {
		if tp.Covers(id) {
			t.Errorf("不该认 (%s): %s", why, id)
		}
	}
	// 不以 / 结尾的前缀: 认它自己与它下面的段, 仍不认段前缀相同的
	exact := mustPrefixes(t, "https://client.example.test/oauth/doc.json")
	if !exact.Covers("https://client.example.test/oauth/doc.json") {
		t.Error("写成完整文档地址的前缀没认它自己")
	}
	if exact.Covers("https://client.example.test/oauth/doc.json.evil") {
		t.Error("认了段前缀相同的网址")
	}
	// 整个主机
	root := mustPrefixes(t, "https://client.example.test/")
	if !root.Covers("https://client.example.test/x") || root.Covers("https://client.example.test/") {
		t.Error("整个主机的前缀: 应认任何路径, 不认根本身 (client_id 的路径不能只是 /)")
	}
	// 功能关着
	if (TrustedPrefixes{}).Covers("https://client.example.test/oauth/doc") {
		t.Error("没列前缀时认了网址")
	}
	// 端口写在前缀里时只认同一个端口
	withPort := mustPrefixes(t, "https://client.example.test:8443/oauth/")
	if !withPort.Covers("https://client.example.test:8443/oauth/x") || withPort.Covers("https://client.example.test/oauth/x") {
		t.Error("带端口的前缀: 端口必须逐字相同")
	}
}

// TestDisplayHost 同意页上的「这是谁」: client_id 网址的主机 (带端口时含端口)。
func TestDisplayHost(t *testing.T) {
	for id, want := range map[string]string{
		"https://client.example.test/oauth/doc":      "client.example.test",
		"https://client.example.test:8443/oauth/doc": "client.example.test:8443",
	} {
		if got := displayHost(id); got != want {
			t.Errorf("displayHost(%s) = %q, 期望 %q", id, got, want)
		}
	}
}

// TestParseClientIDURL client_id 网址的路径不能只是 "/" (§3); 其余规则与前缀相同。
func TestParseClientIDURL(t *testing.T) {
	if _, err := parseClientIDURL("https://client.example.test/"); !errors.Is(err, errRootPath) {
		t.Errorf("路径只是 /: %v", err)
	}
	if _, err := parseClientIDURL("https://client.example.test/doc"); err != nil {
		t.Errorf("合格的 client_id 被拒: %v", err)
	}
}
