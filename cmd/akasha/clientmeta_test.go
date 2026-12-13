package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/client"
)

// TestLoadSettings_按网址认客户端 默认关着; 写错的前缀拒绝启动并指出变量名; 开着时两种视图都先查名单。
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
	reg := client.Registry{}
	front, back, err := newClientDirectories(&reg, s, clientMetadataTransport{})
	if err != nil || front != client.Directory(&reg) || back != client.Directory(&reg) {
		t.Errorf("功能关着时应当只有固定名单: %T %T %v", front, back, err)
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
	front, back, err = newClientDirectories(&reg, s, clientMetadataTransport{})
	if err != nil {
		t.Fatal(err)
	}
	// 后信道只按前缀认, 不取文档: 前缀下的网址立刻认出, 是公开客户端
	c, err := back.FindByClientID(t.Context(), "https://client.example.test/oauth/doc")
	if err != nil || !c.FromMetadataDocument || !c.IsPublic() {
		t.Errorf("后信道: %+v %v", c, err)
	}
	if _, err := front.FindByClientID(t.Context(), "example-app"); !errors.Is(err, client.ErrClientNotFound) {
		t.Errorf("前信道对不是网址的 client_id: %v", err)
	}
	if _, ok := front.(client.Chain); !ok {
		t.Errorf("前信道不是名单 + 按网址认: %T", front)
	}
}
