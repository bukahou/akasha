package idp

import (
	"bufio"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// 库内各包之间依赖方向的【声明】。键与值都是本模块下的顶层包名; 子目录 (如 i18n/i18ntest)
// 算进它所在的顶层包。模块根目录的包 (入口 idp.NewEngine) 记作 "idp"。
//
// # 为什么这个测试存在
//
// 「单向且无环」不等于「符合声明的架构」: 一条计划外的依赖可以不成环、不破坏单向,
// 却从没出现在设计里。机器不会看漏, 也不会因为"上次看过了"而跳过。
//
// # 怎么维护
//
// 新增一条依赖时, 这里会红。两种正确反应:
//
//	① 这条依赖不该有 → 改代码 (经函数或接口注入避开)
//	② 这条依赖是设计的一部分 → 同时更新此表
//
// 【不要】只改这里让测试变绿 —— 那等于把架构约束改成了架构描述。
var declaredDeps = map[string][]string{
	// 入口: 装配各子包 (一次装配, 对外只有一个 Engine)。子包都不引用它; 黑盒测试 (conformance) 不在其中
	// 后台任务的看守与就绪检查项的类型在 internal (与第三方登录入口共用)
	"idp": {"account", "audit", "client", "clientmeta", "consent", "federation", "i18n", "internal", "keys", "login", "op", "ratelimit", "resource", "store"},

	// 入口之间共用、不对外的装配: 后台任务的看守 (internal/background)、就绪检查项的类型 (internal/readiness)。
	// 看守的事件经 audit 通知; 上游发现的任务与上游的就绪检查项从 federation 的上游构造。
	// 另有两个只用标准库的: database/sql 实现共用的死锁重试 (internal/deadlock)、签发与本地账号共用的续期重用宽限
	// (internal/refreshreuse); 以及交给应用保管的签名句柄 (internal/sealed, 另用 HKDF)、跨源的响应头 (internal/crossorigin)
	"internal": {"audit", "federation"},

	// 事件通知的类型与分发: 事件里的用户编号是 account.UserID
	"audit": {"account"},

	// 账号规则在最底层, 不知道任何人 (见 TestAccountIsLeaf); 存储经 account.Store 由调用方实现
	"account": {},

	// 以下几个是自足的基础设施, 不依赖库里任何别的包
	"client":    {}, // 客户端名单
	"i18n":      {}, // 界面文案与语言协商
	"keys":      {}, // 签名、验签、在用公钥集; 公钥登记簿经 KeyRegistry 由调用方实现
	"ratelimit": {}, // 按键限流 (进程内)
	"resource":  {}, // 资源登记
	"rp":        {}, // RP 一侧的协议 (跟任意 OIDC 上游走一遍登录)

	// 页面的安全响应头 (CSP): 库里的页面与外壳的全局中间件用同一份
	"securityheaders": {},

	// 按网址认客户端: 认出的是 client.Client; 向外取文档的次数用 ratelimit 限
	"clientmeta": {"client", "ratelimit"},

	// 协议层调所有下层。对 consent 只用它的数据类型 (给同意页整理的 Prompt) 与提示页;
	// 同意页要的协议能力反过来由调用方注入, consent 不依赖 op。
	// 对 rp 只用回跳地址的判据 (DefaultSafeNext), 与上游一侧同一个出处
	// 签发令牌的事件经 audit 通知; 续期重用宽限的规则在 internal/refreshreuse (与本地账号共用); 只给一个资源签时自己放行跨源
	// (internal/crossorigin, 与 MCP 入口共用)
	"op": {"account", "audit", "client", "consent", "internal", "keys", "ratelimit", "resource", "rp"},

	// 同意页与同意记录、全站共用的提示页: 页面文案来自 i18n, 页面的 CSP 来自 securityheaders
	// 同意、拒绝、撤销的事件经 audit 通知
	"consent": {"account", "audit", "i18n", "securityheaders"}, // account: 用户编号的类型 (account.UserID)

	// 上游 broker。刻意【不】依赖 op ——
	// 它需要的 SafeLocalNext 与 CompleteAuthorize 都由调用方注入。协议部分 (状态 cookie、换票、验 id_token) 用 rp
	// 上游登录成功与失败的事件经 audit 通知
	"federation": {"account", "audit", "rp"},

	// 托管页是纯渲染器, 只依赖界面文案。
	// 它需要的 SafeLocalNext 与 federation 一样由调用方注入, 不 import op。
	"login": {"i18n"},

	// 协议状态的存储合在一起 (Records)、内存实现与契约测试 (storetest); 各接口定义在 op、consent。
	// 现成的 database/sql 实现 (sqlstore) 也在这里: 同样只依赖这几个包, 不引入任何 SQL 驱动 (见 forbiddenModules)
	// 编号的建表步骤与版本核对用 sqlschema; 死锁的重试用 internal/deadlock, 并经 store.RetryOnDeadlock 给自己写存储的应用
	"store": {"account", "consent", "internal", "op", "sqlschema"},

	// HTTP 黑盒测试: 只通过 HTTP 观察被测服务, 不依赖库里任何别的包 (任何宿主都能跑它)
	"conformance": {},

	// 编号的建表步骤与版本表: 两个 database/sql 实现 (store/sqlstore、localaccount/sqlstore) 共用, 只用 database/sql
	"sqlschema": {},

	// 本地账号模块 (不嵌 Engine, 不认识上游身份): 门面与公开类型在包本身, 规则层在 internal/ 下 (都是叶子);
	// 用户编号是 account.UserID, 注销的编排在 account, 事件经 audit 通知 (引用闭包另见 entries_arch_test.go);
	// 信件模板的语言表、语言协商与部署者信息来自 i18n (与页面同一份)
	// 现成的 database/sql 实现 (localaccount/sqlstore) 的建表步骤与版本核对用 sqlschema, 死锁的重试用 internal/deadlock,
	// 续期的重用宽限用 internal/refreshreuse (internal 里只引用这两个: 引用闭包里有 federation 时 entries_arch_test.go 会红)
	"localaccount": {"account", "audit", "i18n", "internal", "sqlschema"},

	// 第三方登录入口 (不签发, 不认识本地账号): 上游往返与身份裁决用 federation、account, 回跳目标的默认判据来自 rp,
	// 后台任务的看守与就绪检查项的类型在 internal (与 Engine 共用), 注销的事件经 audit 通知 (引用闭包另见 entries_arch_test.go)
	"sociallogin": {"account", "audit", "federation", "internal", "rp"},

	// MCP 入口 (应用给自己的接口签访问令牌, 自己核对; 不引用入口包与另外两个入口, 见 entries_arch_test.go): 协议核心、同意记录、
	// 按网址认程序、资源登记与存储接口都用现成的; federation 只用对外根地址与路径前缀的判据; 后台任务的看守、就绪检查项、
	// 签名的句柄与跨源的响应头在 internal
	"mcpaccess": {"account", "audit", "client", "clientmeta", "consent", "federation", "internal", "op", "resource", "store"},
}

// modulePath 本模块的路径。
const modulePath = "github.com/bukahou/akasha/pkg/idp"

// rootPackage 模块根目录的包在声明里的名字。
const rootPackage = "idp"

// hostModulePrefix akasha 主模块 (外壳) 的路径前缀。外壳依赖库, 库不能反过来引用外壳。
const hostModulePrefix = "github.com/bukahou/akasha/"

// examplesModule 不发布的子模块 (自带 go.mod): 示例与 SQLite 上的测试。它引用库, 库不能引用它;
// 它的目录不算库的包 (遍历时跳过)。
const examplesModule = modulePath + "/examples"

// forbiddenModules 库的 go.mod 里 (含间接依赖) 不得出现的模块: 数据库、表结构迁移、
// 读环境变量、追踪的 SDK 与导出器都属于外壳。它们一旦进来, 每个导入本库的程序都得跟着带上。
//
// SQL 驱动也在其中: sqlstore 只用 database/sql, 驱动由应用选。对 SQLite 的测试与示例在不发布的子模块
// (examples) 里, 驱动只进那个模块的 go.mod。
var forbiddenModules = []string{
	"gorm.io/",
	"github.com/go-sql-driver/mysql",
	"modernc.org/sqlite",
	"github.com/mattn/go-sqlite3",
	"github.com/ncruces/go-sqlite3",
	"github.com/lib/pq",
	"github.com/jackc/pgx",
	"github.com/pressly/goose",
	"github.com/caarlos0/env",
	"go.opentelemetry.io/otel/sdk",
	"go.opentelemetry.io/otel/exporters",
	// 本地账号模块的 Redis 实现与 WebAuthn 是独立模块: 不用它们的应用不该带上它们的依赖
	"github.com/redis/",
	"github.com/go-webauthn/",
}

func TestDependencyDirection(t *testing.T) {
	actual := moduleImports(t)

	for pkg, deps := range actual {
		want, declared := declaredDeps[pkg]
		if !declared {
			t.Errorf("包 %q 未在 declaredDeps 中登记 —— 新增包时必须同时声明它的依赖", pkg)
			continue
		}
		for _, dep := range deps {
			if !slices.Contains(want, dep) {
				t.Errorf("未声明的依赖: %s → %s\n"+
					"  若这条依赖是有意引入的, 需同时更新 declaredDeps;\n"+
					"  若是无意引入的, 考虑经函数或接口注入避开", pkg, dep)
			}
		}
		// 声明了却实际没有的依赖 —— 说明声明过时了, 同样要报
		for _, d := range want {
			if !slices.Contains(deps, d) {
				t.Errorf("声明了但实际不存在的依赖: %s → %s (声明已过时, 请清理)", pkg, d)
			}
		}
	}
	for pkg := range declaredDeps {
		if _, ok := actual[pkg]; !ok {
			t.Errorf("declaredDeps 中登记了 %q, 但本模块下不存在该包 (包已删除? 请同步清理声明)", pkg)
		}
	}
}

// TestAccountIsLeaf 单独立一条: 账号规则必须是依赖图的叶子。
//
// 这是整个架构最重要的一条约束 —— account 一旦依赖别人, 就意味着"谁是用户"
// 这件事开始受协议层或传输层影响。它值得一个独立的、名字自解释的测试,
// 而不是淹没在上面那张表里。
func TestAccountIsLeaf(t *testing.T) {
	deps, ok := moduleImports(t)["account"]
	if !ok {
		t.Fatal("本模块下没有 account 包")
	}
	if len(deps) != 0 {
		t.Errorf("account 依赖了 %v —— 账号规则必须在最底层, 不依赖库里任何别的包", deps)
	}
}

// TestModuleRequirements_不含外壳的依赖 库的 go.mod 里没有 forbiddenModules 中的任何一个。
func TestModuleRequirements_不含外壳的依赖(t *testing.T) {
	f, err := os.Open("go.mod")
	if err != nil {
		t.Fatalf("读取 go.mod 失败: %v", err)
	}
	defer f.Close()
	var requires int
	inBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		var path string
		switch {
		case line == "require (":
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case inBlock && line != "" && !strings.HasPrefix(line, "//"):
			path = strings.Fields(line)[0]
		case strings.HasPrefix(line, "require "):
			path = strings.Fields(line)[1]
		}
		if path == "" {
			continue
		}
		requires++
		for _, bad := range forbiddenModules {
			if strings.HasPrefix(path, bad) {
				t.Errorf("go.mod 里有 %s —— 它属于外壳或应用, 不能成为库的依赖", path)
			}
		}
		if strings.HasPrefix(path, hostModulePrefix) {
			t.Errorf("go.mod 里有 %s —— 库不能依赖 akasha 的其他模块", path)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("go.mod 里共 %d 个依赖", requires)
}

// moduleImports 本模块下每个顶层包 (含其子目录) 的非测试文件引用的本模块内其他顶层包,
// 去重排序。引用了 akasha 主模块的任何包时直接报错。
// 排除 _test.go: 测试文件为了构造场景可以 import 更多东西, 不代表生产依赖。
func moduleImports(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			// 嵌套的模块 (自带 go.mod, 如 examples) 不是库的一部分
			if _, err := os.Stat(filepath.Join(path, "go.mod")); path != "." && err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		top, _, nested := strings.Cut(filepath.ToSlash(path), "/")
		if !nested {
			top = rootPackage // 模块根目录: 入口
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		if _, ok := out[top]; !ok {
			out[top] = nil
		}
		for _, imp := range f.Imports {
			ip := strings.Trim(imp.Path.Value, `"`)
			if ip == modulePath {
				if !slices.Contains(out[top], rootPackage) {
					out[top] = append(out[top], rootPackage)
				}
				continue
			}
			if ip == examplesModule || strings.HasPrefix(ip, examplesModule+"/") {
				t.Errorf("%s 引用了 %s —— 库不能引用不发布的子模块", path, ip)
				continue
			}
			if rest, ok := strings.CutPrefix(ip, modulePath+"/"); ok {
				dep, _, _ := strings.Cut(rest, "/")
				if dep != top && !slices.Contains(out[top], dep) {
					out[top] = append(out[top], dep)
				}
				continue
			}
			if strings.HasPrefix(ip, hostModulePrefix) {
				t.Errorf("%s 引用了 %s —— 库不能引用 akasha 主模块", path, ip)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("遍历本模块失败: %v", err)
	}
	for _, deps := range out {
		slices.Sort(deps)
	}
	return out
}
