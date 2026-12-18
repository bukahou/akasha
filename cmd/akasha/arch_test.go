package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 依赖方向的【声明】—— 须与本包 doc 注释一致。
//
// 键是 internal/ 下的包; 值里不带前缀的是 internal/ 下的包, 带 idp/ 前缀的是
// 身份内核库 pkg/idp 里的包 ("idp" 是库的入口包本身; 库内各包之间的方向由 pkg/idp/arch_test.go 管)。
// 启动程序本身 (cmd/akasha) 的依赖另在 declaredCommandDeps。
//
// # 为什么这个测试存在
//
// 「单向且无环」不等于「符合声明的架构」: 一条计划外的依赖可以不成环、
// 不破坏单向, 却从没出现在设计里。
//
// 无环 ≠ 符合设计。人来查这类东西, 判据的措辞决定了会去看什么;
// 机器不会看漏, 也不会因为"上次看过了"而跳过。
//
// # 怎么维护
//
// 新增一条依赖时, 这里会红。两种正确反应:
//
//	① 这条依赖不该有 → 改代码 (比如像 federation 那样用函数注入避开)
//	② 这条依赖是设计的一部分 → 同时更新此表与 main 的 doc 注释
//
// 【不要】只改这里让测试变绿 —— 那等于把架构约束改成了架构描述。
var declaredDeps = map[string][]string{
	// 环境变量配置: 自足, 不依赖任何内部包
	"config": {},

	// 数据库连接、表结构迁移, 以及库里存储接口的实现 (授权记录与 pairwise 映射、同意记录、账号存储、公钥登记簿)
	"storage": {"idp/account", "idp/consent", "idp/keys", "idp/op", "idp/store"},

	// 全局中间件里的按来源地址限流用 ratelimit 的接口; 安全头里的 CSP 来自 securityheaders (与同意页同一个出处)
	"server": {"idp/ratelimit", "idp/securityheaders"},

	// 追踪: 服务端 span 里写 server 解析出的来源与请求编号; SDK 的错误日志用 ratelimit 的闸门
	"telemetry": {"idp/ratelimit", "server"},
}

// declaredCommandDeps 启动程序 (cmd/akasha, 本包的非测试文件) 的依赖: 外壳的各包, 身份内核的入口
// (idp.NewEngine 装配各 feature), 以及外壳自己要读写的库里的类型 (客户端名单与资源登记的文件、
// 公钥集来源、上游、限流规则、页面文案的语言、协议端点的种类)。
var declaredCommandDeps = []string{
	"config", "server", "storage", "telemetry",
	"idp", "idp/client", "idp/clientmeta", "idp/federation", "idp/i18n", "idp/keys", "idp/op", "idp/ratelimit", "idp/resource",
}

const internalPrefix = "github.com/bukahou/akasha/internal/"

// idpModule 身份内核库的模块路径 (它的入口包); 在声明里记作 "idp"。
const idpModule = "github.com/bukahou/akasha/pkg/idp"

// idpPrefix 身份内核库的包路径前缀; 它下面的包在声明里记作 "idp/<包名>"。
const idpPrefix = "github.com/bukahou/akasha/pkg/idp/"

func TestDependencyDirection(t *testing.T) {
	root := filepath.Join("..", "..", "internal")

	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("读取 internal/ 失败: %v", err)
	}

	seen := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pkg := e.Name()
		actual := internalImportsOf(t, filepath.Join(root, pkg))
		if actual == nil {
			continue // 目录里没有 Go 源码 (如 login/templates)
		}
		seen[pkg] = true

		want, declared := declaredDeps[pkg]
		if !declared {
			t.Errorf("包 %q 未在 declaredDeps 中登记 —— 新增包时必须同时声明它的依赖", pkg)
			continue
		}

		allowed := map[string]bool{}
		for _, d := range want {
			allowed[d] = true
		}
		for _, dep := range actual {
			if !allowed[dep] {
				t.Errorf("未声明的依赖: %s → %s\n"+
					"  若这条依赖是有意引入的, 需同时更新 declaredDeps 与 cmd/akasha/main.go 的 doc 注释;\n"+
					"  若是无意引入的, 考虑像 federation 那样用函数注入避开", pkg, dep)
			}
		}
		// 声明了却实际没有的依赖 —— 说明声明过时了, 同样要报
		for _, d := range want {
			if !contains(actual, d) {
				t.Errorf("声明了但实际不存在的依赖: %s → %s (声明已过时, 请清理)", pkg, d)
			}
		}
	}

	for pkg := range declaredDeps {
		if !seen[pkg] {
			t.Errorf("declaredDeps 中登记了 %q, 但 internal/ 下不存在该包 (包已删除? 请同步清理声明)", pkg)
		}
	}
}

// internalImportsOf 解析一个包目录, 返回它 import 的内部包名与库里的包名 (后者带 idp/ 前缀; 去重排序)。
// 排除 _test.go: 测试文件为了构造场景可以 import 更多东西, 不代表生产依赖。
func internalImportsOf(t *testing.T, dir string) []string {
	t.Helper()

	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("解析 %s 失败: %v", dir, err)
	}
	if len(pkgs) == 0 {
		return nil
	}

	set := map[string]bool{}
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, imp := range f.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				if path == idpModule {
					set["idp"] = true
					continue
				}
				// pkg/idp/i18n/i18ntest → idp/i18n (只看顶层包)
				if rest, ok := strings.CutPrefix(path, idpPrefix); ok {
					set["idp/"+strings.SplitN(rest, "/", 2)[0]] = true
					continue
				}
				if !strings.HasPrefix(path, internalPrefix) {
					continue
				}
				// internal/storage/storagetest → storage (只看顶层包)
				rest := strings.TrimPrefix(path, internalPrefix)
				set[strings.SplitN(rest, "/", 2)[0]] = true
			}
		}
	}

	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestDependencyDirection_启动程序 启动程序 (本包) 的依赖与 declaredCommandDeps 一致: 多了、少了都报。
func TestDependencyDirection_启动程序(t *testing.T) {
	actual := internalImportsOf(t, ".")
	for _, dep := range actual {
		if !contains(declaredCommandDeps, dep) {
			t.Errorf("未声明的依赖: cmd/akasha → %s (若是有意的, 同时更新 declaredCommandDeps 与 main.go 的 doc 注释)", dep)
		}
	}
	for _, d := range declaredCommandDeps {
		if !contains(actual, d) {
			t.Errorf("声明了但实际不存在的依赖: cmd/akasha → %s (声明已过时, 请清理)", d)
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
