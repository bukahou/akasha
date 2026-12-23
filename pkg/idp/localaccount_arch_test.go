package idp

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// localAccountDeps 本地账号模块各子包 (认到子目录) 的依赖声明: 键与值都是本模块下的包路径 (相对模块根)。
// 上面的 declaredDeps 把子目录算进顶层包, 看不出规则层的叶子之间有没有互相引用; 这张表补上这一层。
//
// 规则层 (internal/*) 都是叶子: 互不引用, 只有用到用户编号的引用 account、会话的重用宽限引用与签发共用的那一份规则。门面 (localaccount) 调它们;
// 存储实现与契约测试只依赖门面的公开类型 (内存实现另经 audit 发淘汰事件, SQL 实现另用死锁的重试)。
var localAccountDeps = map[string][]string{
	"localaccount":                       {"account", "audit", "internal/refreshreuse", "localaccount/internal/admission", "localaccount/internal/attempts", "localaccount/internal/breach", "localaccount/internal/device", "localaccount/internal/flow", "localaccount/internal/passwordhash", "localaccount/internal/session", "localaccount/internal/verification", "localaccount/messages"},
	"localaccount/messages":              {"i18n"},
	"localaccount/memstore":              {"account", "audit", "localaccount"},
	"localaccount/sqlstore":              {"account", "internal/deadlock", "localaccount", "sqlschema"},
	"localaccount/localaccounttest":      {"account", "localaccount"},
	"localaccount/internal/admission":    {},
	"localaccount/internal/attempts":     {},
	"localaccount/internal/breach":       {},
	"localaccount/internal/device":       {},
	"localaccount/internal/flow":         {"account"},
	"localaccount/internal/passwordhash": {},
	"localaccount/internal/session":      {"internal/refreshreuse"},
	"localaccount/internal/verification": {},
}

// notImportingLocalAccount 引用它就把本地账号模块带进托管形与协议层的包。
var notImportingLocalAccount = []string{"idp", "op", "consent", "federation", "login", "store", "account", "audit"}

func TestLocalAccount_子包的依赖方向(t *testing.T) {
	actual := subpackageImports(t, "localaccount")
	for _, v := range localAccountViolations(actual, localAccountDeps) {
		t.Error(v)
	}
}

// 阳性对照: 人为的违规清单必须被报出来, 否则上面那条检查是摆设。
func TestLocalAccount_子包的依赖方向_阳性对照(t *testing.T) {
	bad := map[string][]string{
		"localaccount/internal/flow":    {"account", "localaccount/internal/session"}, // 叶子互相引用
		"localaccount/internal/session": {"localaccount"},                             // 叶子反过来引用门面
		"localaccount/newpkg":           {},                                           // 没登记的包
	}
	got := localAccountViolations(bad, localAccountDeps)
	for _, want := range []string{"localaccount/internal/flow → localaccount/internal/session", "localaccount/internal/session → localaccount", "localaccount/newpkg"} {
		if !slices.ContainsFunc(got, func(v string) bool { return strings.Contains(v, want) }) {
			t.Errorf("没报出 %q (报出的: %v)", want, got)
		}
	}
}

func TestLocalAccount_协议层与托管形的包不引用它(t *testing.T) {
	for pkg, deps := range moduleImports(t) {
		if slices.Contains(notImportingLocalAccount, pkg) && slices.Contains(deps, "localaccount") {
			t.Errorf("%s 引用了 localaccount: 托管形与协议层不带本地账号模块", pkg)
		}
	}
	if slices.Contains(declaredDeps["idp"], "localaccount") {
		t.Error("declaredDeps 里入口包 idp 声明了 localaccount")
	}
}

func localAccountViolations(actual, declared map[string][]string) []string {
	var out []string
	for pkg, deps := range actual {
		want, ok := declared[pkg]
		if !ok {
			out = append(out, "包 "+pkg+" 没有在 localAccountDeps 里登记")
			continue
		}
		for _, d := range deps {
			if !slices.Contains(want, d) {
				out = append(out, "未声明的依赖: "+pkg+" → "+d)
			}
		}
		for _, d := range want {
			if !slices.Contains(deps, d) {
				out = append(out, "声明了但实际不存在的依赖: "+pkg+" → "+d)
			}
		}
	}
	for pkg := range declared {
		if _, ok := actual[pkg]; !ok {
			out = append(out, "localAccountDeps 登记了 "+pkg+", 但不存在这个包")
		}
	}
	slices.Sort(out)
	return out
}

// subpackageImports root 目录下每个包 (认到子目录) 的非测试文件引用的本模块内的包 (相对模块根), 去重排序。
func subpackageImports(t *testing.T, root string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); path != root && err == nil {
				return filepath.SkipDir // 独立模块 (如 redisstore) 不算
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		pkg := filepath.ToSlash(filepath.Dir(path))
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		if _, ok := out[pkg]; !ok {
			out[pkg] = nil
		}
		for _, imp := range f.Imports {
			ip := strings.Trim(imp.Path.Value, `"`)
			rest, ok := strings.CutPrefix(ip, modulePath+"/")
			if !ok || rest == pkg || slices.Contains(out[pkg], rest) {
				continue
			}
			out[pkg] = append(out[pkg], rest)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("遍历 %s 失败: %v", root, err)
	}
	for _, deps := range out {
		slices.Sort(deps)
	}
	return out
}
