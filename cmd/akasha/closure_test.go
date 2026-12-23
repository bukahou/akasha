package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// localAccountPrefix 身份内核的本地账号模块 (及它下面的独立模块)。托管形 (akasha 服务) 不启用它:
// 外壳的任何包、经任何一层间接引用, 都不能把它带进来。
const localAccountPrefix = idpPrefix + "localaccount"

// socialLoginPrefix 身份内核的第三方登录入口 (给内置的应用用)。外壳用的是 Engine, 同样不能把它带进来。
const socialLoginPrefix = idpPrefix + "sociallogin"

// mcpAccessPrefix 身份内核的 MCP 入口 (内置的应用给自己的接口签令牌)。外壳给别的应用的接口签, 用的是 Engine, 同样不能把它带进来。
const mcpAccessPrefix = idpPrefix + "mcpaccess"

// TestImportClosure_不含本地账号模块 外壳全部包 (含启动程序) 的引用闭包里没有 localaccount、sociallogin 与 mcpaccess。
// 只看直接依赖的 declaredDeps 管不到间接的一层 (外壳引用的库里的包再引用它), 所以按 go list 的闭包查。
func TestImportClosure_不含本地账号模块(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", "./...")
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps 失败: %v", err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, idpModule) {
		t.Fatalf("闭包里连身份内核的入口都没有 (%d 个包): 这条检查没在看外壳", len(deps))
	}
	if bad := localAccountInClosure(deps); len(bad) > 0 {
		t.Errorf("外壳的引用闭包里有本地账号模块、第三方登录入口或 MCP 入口: %v", bad)
	}
}

// 阳性对照: 人为放进去的包必须被认出来, 名字相近的不误报。
func TestImportClosure_不含本地账号模块_阳性对照(t *testing.T) {
	deps := []string{idpModule, idpPrefix + "op", localAccountPrefix, localAccountPrefix + "/memstore", idpPrefix + "localaccountish",
		socialLoginPrefix, socialLoginPrefix + "/x", idpPrefix + "socialloginish",
		mcpAccessPrefix, mcpAccessPrefix + "/x", idpPrefix + "mcpaccessish"}
	got := localAccountInClosure(deps)
	if !slices.Equal(got, []string{localAccountPrefix, localAccountPrefix + "/memstore", socialLoginPrefix, socialLoginPrefix + "/x",
		mcpAccessPrefix, mcpAccessPrefix + "/x"}) {
		t.Fatalf("得到 %v", got)
	}
}

// localAccountInClosure deps 里属于本地账号模块、第三方登录入口或 MCP 入口 (含子包) 的那些。
func localAccountInClosure(deps []string) []string {
	var out []string
	for _, d := range deps {
		for _, p := range []string{localAccountPrefix, socialLoginPrefix, mcpAccessPrefix} {
			if d == p || strings.HasPrefix(d, p+"/") {
				out = append(out, d)
				break
			}
		}
	}
	return out
}
