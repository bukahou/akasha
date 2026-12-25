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
// 它不认识上游身份 (federation、rp), 也不签发 (入口包、op、keys、consent、client、clientmeta、resource、store、login), 与第三方登录
// 入口互不引用。
// 只看直接依赖的 declaredDeps 管不到间接的一层, 所以按 go list 的闭包查。
var localAccountMustNotReach = []string{rootPackage, "federation", "rp", "op", "keys", "consent", "client", "clientmeta", "resource",
	"store", "login", "sociallogin", "mcpaccess"}

// socialLoginMustNotReach 第三方登录入口经任何一层间接引用都不能带进来的包: 它不签发 (入口包、op、keys、consent、
// client、clientmeta、resource、store、login 与页面文案 i18n、协议状态的建表 sqlschema), 与本地账号模块互不引用。
var socialLoginMustNotReach = []string{rootPackage, "op", "keys", "consent", "client", "clientmeta", "resource", "store", "login",
	"i18n", "sqlschema", "localaccount", "mcpaccess"}

// mcpAccessMustNotReach MCP 入口经任何一层间接引用都不能带进来的包: 与另外两个入口互不引用, 也不引用入口包 (它装配的是给别的应用
// 登录的那一套) 与库的登录页。
var mcpAccessMustNotReach = []string{rootPackage, "sociallogin", "localaccount", "login"}

func TestMCPAccess_引用闭包不含别的入口(t *testing.T) {
	deps := listDeps(t, ".", "./mcpaccess/...")
	for _, want := range []string{modulePath + "/mcpaccess", modulePath + "/op", modulePath + "/store"} {
		if !slices.Contains(deps, want) {
			t.Fatalf("./mcpaccess/... 的闭包里没有 %s (%d 个包): 这条检查没在看 MCP 入口", want, len(deps))
		}
	}
	if bad := reachedPackages(deps, mcpAccessMustNotReach); len(bad) > 0 {
		t.Errorf("MCP 入口的引用闭包里有 %v", bad)
	}
}

// 阳性对照: 整个模块的闭包里这几样都在, 名单里的每一项都认得出来; 名字相近的不误报。
func TestMCPAccess_引用闭包不含别的入口_阳性对照(t *testing.T) {
	got := reachedPackages(listDeps(t, ".", "./..."), mcpAccessMustNotReach)
	for _, want := range []string{modulePath, modulePath + "/sociallogin", modulePath + "/localaccount", modulePath + "/login"} {
		if !slices.Contains(got, want) {
			t.Errorf("整个模块的闭包里没认出 %s (认出的: %v)", want, got)
		}
	}
	synthetic := []string{modulePath + "/mcpaccess", modulePath + "/loginx", modulePath + "/localaccount/memstore", modulePath + "/op"}
	if got := reachedPackages(synthetic, mcpAccessMustNotReach); !slices.Equal(got, []string{modulePath + "/localaccount/memstore"}) {
		t.Errorf("人为的闭包: 得到 %v, 期望只认出 localaccount/memstore", got)
	}
}

func TestSocialLogin_引用闭包不含签发的包与本地账号模块(t *testing.T) {
	deps := listDeps(t, ".", "./sociallogin/...")
	for _, want := range []string{modulePath + "/sociallogin", modulePath + "/federation", modulePath + "/account"} {
		if !slices.Contains(deps, want) {
			t.Fatalf("./sociallogin/... 的闭包里没有 %s (%d 个包): 这条检查没在看第三方登录入口", want, len(deps))
		}
	}
	if bad := reachedPackages(deps, socialLoginMustNotReach); len(bad) > 0 {
		t.Errorf("第三方登录入口的引用闭包里有 %v: 它不签发, 也不认识本地账号", bad)
	}
}

// 阳性对照: 整个模块的闭包里这几样都在, 名单里的每一项都认得出来; 名字相近的不误报。
func TestSocialLogin_引用闭包不含签发的包与本地账号模块_阳性对照(t *testing.T) {
	got := reachedPackages(listDeps(t, ".", "./..."), socialLoginMustNotReach)
	for _, name := range socialLoginMustNotReach {
		want := modulePath + "/" + name
		if name == rootPackage {
			want = modulePath
		}
		if !slices.Contains(got, want) {
			t.Errorf("整个模块的闭包里没认出 %s (认出的: %v)", want, got)
		}
	}
	synthetic := []string{modulePath + "/sociallogin", modulePath + "/federation", modulePath + "/localaccount/memstore",
		modulePath + "/internal/background", modulePath + "/i18nx"}
	if got := reachedPackages(synthetic, socialLoginMustNotReach); !slices.Equal(got, []string{modulePath + "/localaccount/memstore"}) {
		t.Errorf("人为的闭包: 得到 %v, 期望只认出 localaccount/memstore", got)
	}
}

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
		modulePath + "/consent", modulePath + "/client", modulePath + "/clientmeta", modulePath + "/resource", modulePath + "/store",
		modulePath + "/login"} {
		if !slices.Contains(got, want) {
			t.Errorf("入口包的闭包里没认出 %s (认出的: %v)", want, got)
		}
	}
	synthetic := []string{modulePath + "/localaccount", modulePath + "/store/sqlstore", modulePath + "/rpx", modulePath + "/account",
		modulePath + "/sociallogin"}
	if got := reachedPackages(synthetic, localAccountMustNotReach); !slices.Equal(got, []string{modulePath + "/store/sqlstore", modulePath + "/sociallogin"}) {
		t.Errorf("人为的闭包: 得到 %v, 期望只认出 store/sqlstore 与 sociallogin", got)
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
