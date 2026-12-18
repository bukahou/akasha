package main

import (
	"strings"
	"testing"
)

// TestLoadSettings_按网址认客户端 默认关着; 写错的前缀拒绝启动并指出变量名; 列了两个前缀时都认。
// 开着时两种视图都先查名单 —— 那一半由身份内核负责, 见 pkg/idp 的 TestClientDirectories_按网址认客户端。
func TestLoadSettings_按网址认客户端(t *testing.T) {
	setValidEnv(t)
	t.Setenv("AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES", "")
	s, err := loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.clientMetadataPrefixes.Enabled() {
		t.Error("不配时开着")
	}

	for _, bad := range []string{"http://client.example.test/oauth/", "https://client.example.test/oauth/?x", "https://u@client.example.test/oauth/"} {
		t.Setenv("AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES", bad)
		if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES") {
			t.Errorf("%q: %v, 期望拒绝并指出变量名", bad, err)
		}
	}

	t.Setenv("AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES", "https://client.example.test/oauth/,https://other.example.test/x/")
	s, err = loadSettings()
	if err != nil || !s.clientMetadataPrefixes.Enabled() || len(s.clientMetadataPrefixes.Strings()) != 2 {
		t.Fatalf("两个前缀: %v %v", s, err)
	}
}
