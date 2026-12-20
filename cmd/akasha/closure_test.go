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

// TestImportClosure_不含本地账号模块 外壳全部包 (含启动程序) 的引用闭包里没有 localaccount。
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
		t.Errorf("外壳的引用闭包里有本地账号模块: %v", bad)
	}
}

// 阳性对照: 人为放进去的包必须被认出来。
func TestImportClosure_不含本地账号模块_阳性对照(t *testing.T) {
	deps := []string{idpModule, idpPrefix + "op", localAccountPrefix, localAccountPrefix + "/memstore", idpPrefix + "localaccountish"}
	got := localAccountInClosure(deps)
	if !slices.Equal(got, []string{localAccountPrefix, localAccountPrefix + "/memstore"}) {
		t.Fatalf("得到 %v", got)
	}
}

func localAccountInClosure(deps []string) []string {
	var out []string
	for _, d := range deps {
		if d == localAccountPrefix || strings.HasPrefix(d, localAccountPrefix+"/") {
			out = append(out, d)
		}
	}
	return out
}
