package main

import (
	"bytes"
	"os"
	"os/exec"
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

	// 一条都没有: 说明指明本服务的配置项 (库的说法不点名配置项, 外壳在边界上换掉)
	empty := filepath.Join(t.TempDir(), "resources.yaml")
	if err := os.WriteFile(empty, []byte("resources: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runValidateResources([]string{empty, clients}, &out, &errOut); code != 1 ||
		errOut.String() != "✗ 资源文件没有任何条目 —— 不需要资源时不配 AKASHA_RESOURCES_FILE 即可\n" {
		t.Errorf("空的资源文件: 退出码 %d, 输出 %q", code, errOut.String())
	}

	for _, args := range [][]string{nil, {resources}, {resources, clients, "extra"}} {
		errOut.Reset()
		if code := runValidateResources(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("参数 %q: 退出码 %d, 期望 2 并打印用法", args, code)
		}
	}
}

// TestSubcommands_参数不对按用法退出 ⭐ 每个子命令参数个数不对时退出码 2 并打印用法,
// 不落到服务启动 (少给一个参数的自查命令不能变成启动一个服务)。
func TestSubcommands_参数不对按用法退出(t *testing.T) {
	wrong := map[string][]string{
		"version":            {"extra"},
		"validate-clients":   nil,
		"validate-resources": nil,
		"validate-config":    {"extra"},
		"migrate":            nil,
		"public-keys":        nil,
		"account":            nil,
	}
	for name, run := range subcommands {
		args, ok := wrong[name]
		if !ok {
			t.Errorf("子命令 %q 没有用法测试", name)
			continue
		}
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("%s %q: 退出码 %d, stderr %q; 期望 2 并打印用法", name, args, code, errOut.String())
		}
	}
	if len(wrong) != len(subcommands) {
		t.Errorf("用法测试里有 %d 项, 子命令有 %d 个", len(wrong), len(subcommands))
	}
}

// TestRunValidateClients 客户端名单的本地自查: 示例文件通过, 坏文件退出码 1。
func TestRunValidateClients(t *testing.T) {
	clients := filepath.Join("..", "..", "scripts", "clients.example.yaml")
	var out, errOut bytes.Buffer
	if code := runValidateClients([]string{clients}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "合法") {
		t.Fatalf("示例文件: 退出码 %d, 输出 %q %q", code, out.String(), errOut.String())
	}
	bad := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(bad, []byte("clients:\n  - unknown_field: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := runValidateClients([]string{bad}, &out, &errOut); code != 1 || !strings.HasPrefix(errOut.String(), "✗") {
		t.Errorf("坏文件: 退出码 %d, 输出 %q; 期望 1", code, errOut.String())
	}
}

// TestVersion_构建时注入 ⭐ 用 -ldflags -X main.version 构建出的程序打印注入的版本号 ——
// 镜像构建就是这么注入的; 变量名对不上时链接器静默忽略, 只有真构建一次才看得出来。
func TestVersion_构建时注入(t *testing.T) {
	if testing.Short() {
		t.Skip("要构建一次程序")
	}
	bin := filepath.Join(t.TempDir(), "akasha")
	const want = "v0.0.0-injected.test"
	build := exec.Command("go", "build", "-ldflags", "-X main.version="+want, "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("构建失败: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("akasha version: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("akasha version = %q, 期望 %q", got, want)
	}

	// 不注入时是 dev
	var stdout, stderr bytes.Buffer
	if code := runVersion(nil, &stdout, &stderr); code != 0 || strings.TrimSpace(stdout.String()) != "dev" {
		t.Errorf("没注入时: 退出码 %d, 输出 %q", code, stdout.String())
	}
}
