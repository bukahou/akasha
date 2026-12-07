package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunValidateResources 资源文件的本地自查: 与启动同一套校验, sector 对照 clients 文件。
func TestRunValidateResources(t *testing.T) {
	clients := filepath.Join("..", "..", "scripts", "clients.example.yaml")
	resources := filepath.Join("..", "..", "scripts", "resources.example.yaml")

	var out, errOut bytes.Buffer
	if code := runValidateResources([]string{resources, clients}, &out, &errOut); code != 0 {
		t.Fatalf("示例文件没通过: 退出码 %d, %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "1 个资源") {
		t.Errorf("输出 = %q", out.String())
	}

	// sector 指向 clients 文件里没有的客户端
	raw, err := os.ReadFile(resources)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "resources.yaml")
	if err := os.WriteFile(bad, []byte(strings.Replace(string(raw), "sector: example-app", "sector: no-such-client", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runValidateResources([]string{bad, clients}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "sector") {
		t.Errorf("sector 写错: 退出码 %d, 输出 %q; 期望 1 并指出 sector", code, errOut.String())
	}

	for _, args := range [][]string{nil, {resources}, {resources, clients, "extra"}} {
		errOut.Reset()
		if code := runValidateResources(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("参数 %q: 退出码 %d, 期望 2 并打印用法", args, code)
		}
	}
}
