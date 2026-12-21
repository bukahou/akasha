package idp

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

// localAccountMustNotReach 本地账号模块 (含子包与它下面的独立模块 redisstore) 经任何一层间接引用都不能带进来的包:
// 它不认识上游身份 (federation、rp), 也不签发 (入口包、op、keys、consent、store、login)。
// 只看直接依赖的 declaredDeps 管不到间接的一层, 所以按 go list 的闭包查。
var localAccountMustNotReach = []string{rootPackage, "federation", "rp", "op", "keys", "consent", "store", "login"}

func TestLocalAccount_引用闭包不含上游与签发的包(t *testing.T) {
	for dir, pattern := range map[string]string{".": "./localaccount/...", "localaccount/redisstore": "./..."} {
		deps := listDeps(t, dir, pattern)
		if !slices.Contains(deps, modulePath+"/localaccount") {
			t.Fatalf("%s 的闭包里连 localaccount 都没有 (%d 个包): 这条检查没在看本地账号模块", filepath.Join(dir, pattern), len(deps))
		}
		if bad := reachedPackages(deps, localAccountMustNotReach); len(bad) > 0 {
			t.Errorf("%s 的引用闭包里有 %v: 本地账号模块不认识上游身份, 也不签发", filepath.Join(dir, pattern), bad)
		}
	}
}

// 阳性对照: 入口包的闭包里一定有这几样 (它装配签发与上游); 人为放进去的、子包也认得出, 名字相近的不误报。
func TestLocalAccount_引用闭包不含上游与签发的包_阳性对照(t *testing.T) {
	got := reachedPackages(listDeps(t, ".", "."), localAccountMustNotReach)
	for _, want := range []string{modulePath, modulePath + "/federation", modulePath + "/rp", modulePath + "/op", modulePath + "/keys",
		modulePath + "/consent", modulePath + "/store", modulePath + "/login"} {
		if !slices.Contains(got, want) {
			t.Errorf("入口包的闭包里没认出 %s (认出的: %v)", want, got)
		}
	}
	synthetic := []string{modulePath + "/localaccount", modulePath + "/store/sqlstore", modulePath + "/rpx", modulePath + "/account"}
	if got := reachedPackages(synthetic, localAccountMustNotReach); !slices.Equal(got, []string{modulePath + "/store/sqlstore"}) {
		t.Errorf("人为的闭包: 得到 %v, 期望只认出 store/sqlstore", got)
	}
}

// listDeps 在 dir 下 go list -deps pattern 的结果 (标准库与外部模块也在里面)。
func listDeps(t *testing.T, dir, pattern string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", pattern)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("在 %s 下 go list -deps %s 失败: %v", dir, pattern, err)
	}
	return strings.Fields(string(out))
}

// reachedPackages deps 里属于 names (本模块的顶层包名; rootPackage 指模块根的入口包) 或其子包的那些。
func reachedPackages(deps, names []string) []string {
	var out []string
	for _, d := range deps {
		for _, n := range names {
			p := modulePath + "/" + n
			if n == rootPackage {
				p = modulePath
			}
			if d == p || (n != rootPackage && strings.HasPrefix(d, p+"/")) {
				out = append(out, d)
				break
			}
		}
	}
	return out
}
