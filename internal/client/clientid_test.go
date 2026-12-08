package client

import (
	"errors"
	"strings"
	"testing"
)

// TestLoadFile_client_id长度上限 clients.yaml 里的 client_id 不得超过库里的列宽:
// 正好 MaxClientIDLength 字节的能加载, 多一个字节拒绝启动。
func TestLoadFile_client_id长度上限(t *testing.T) {
	entry := func(id string) string {
		return `
clients:
  - client_id: "` + id + `"
    client_type: public
    name: x
    redirect_uris: ["https://a.example/cb"]`
	}
	atLimit := strings.Repeat("a", MaxClientIDLength)
	r, err := NewRegistryFromFile(writeYAML(t, entry(atLimit)))
	if err != nil {
		t.Fatalf("正好 %d 字节的 client_id 被拒: %v", MaxClientIDLength, err)
	}
	if !r.Has(atLimit) {
		t.Error("加载之后查不到")
	}
	if _, err := NewRegistryFromFile(writeYAML(t, entry(atLimit+"a"))); !errors.Is(err, errClientIDTooLong) {
		t.Errorf("超长的 client_id 返回 %v, 期望 errClientIDTooLong", err)
	}
}
