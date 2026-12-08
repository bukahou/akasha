package main

import (
	"fmt"
	"io"

	"github.com/bukahou/akasha/internal/client"
)

// version 程序的版本号, 构建时注入: go build -ldflags "-X main.version=v1.2.3"。
// 没注入时是 dev。启动日志与 akasha version 打印它。
var version = "dev"

// subcommandList akasha <子命令> [参数…]: 每个子命令的名字、一句说明 (总用法里列出) 与处理函数
// (拿到子命令之后的参数, 返回进程退出码)。顺序即总用法里的顺序。
//
// 退出码: 0 成功; 1 出错; 2 用法不对 (同时打印用法)。参数个数不对时一律按用法不对退出,
// 不落到服务启动 —— 少给一个参数的自查命令不能悄悄变成启动一个服务。
var subcommandList = []struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}{
	{"version", "打印版本号", runVersion},
	{"validate-config", "用与启动相同的校验检查当前环境里的配置 (不连库、不访问上游)", runValidateConfig},
	{"validate-clients", "校验客户端名单", runValidateClients},
	{"validate-resources", "校验资源登记", runValidateResources},
	{"migrate", "表结构迁移: 查看状态 / 执行未执行的迁移", runMigrate},
	{"public-keys", "对比挂载的公钥集与数据库里在用的公钥 (只读)", runPublicKeys},
	{"account", "按邮箱找账号; 删除一个账号的全部数据", runAccount},
}

// subcommands 子命令名 → 处理函数 (由 subcommandList 生成)。
var subcommands = func() map[string]func(args []string, stdout, stderr io.Writer) int {
	m := make(map[string]func(args []string, stdout, stderr io.Writer) int, len(subcommandList))
	for _, c := range subcommandList {
		m[c.name] = c.run
	}
	return m
}()

// dispatch 按第一个参数分派。没有参数时返回 serve = true (由调用方启动服务), 其余情况返回退出码:
// 已知子命令照它的退出码; help / -h / --help 打印用法, 0; 不认识的打印用法到 stderr, 2 ——
// 拼错的子命令不能悄悄变成启动一个服务。
func dispatch(args []string, stdout, stderr io.Writer) (code int, serve bool) {
	if len(args) == 0 {
		return 0, true
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0, false
	}
	if run, ok := subcommands[args[0]]; ok {
		return run(args[1:], stdout, stderr), false
	}
	fmt.Fprintf(stderr, "不认识的子命令 %q\n\n", args[0])
	printUsage(stderr)
	return 2, false
}

// printUsage 总用法: 不带子命令时启动服务, 以及全部子命令。各子命令的参数见它自己的用法。
func printUsage(w io.Writer) {
	fmt.Fprintln(w, "用法: akasha [子命令 [参数…]]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "不带子命令时启动服务 (配置全部来自环境变量)。子命令:")
	for _, c := range subcommandList {
		fmt.Fprintf(w, "  %-20s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(w, "  %-20s %s\n", "help", "打印这段用法")
}

// runVersion akasha version: 打印版本号。
func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "用法: akasha version")
		return 2
	}
	fmt.Fprintln(stdout, version)
	return 0
}

// runValidateClients akasha validate-clients <clients.yaml>: 提交客户端名单前的本地自查。
// 与启动共用同一套校验 (NewRegistryFromFile), 不存在"本地过了线上炸"的口径差。
// 不需要数据库连接串与盐。
func runValidateClients(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "用法: akasha validate-clients <clients.yaml>")
		return 2
	}
	reg, err := client.NewRegistryFromFile(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "✓ %s 合法, %d 个 client\n", args[0], reg.Size())
	return 0
}

// runValidateConfig akasha validate-config: 用与启动相同的校验检查当前环境里的配置。
// 只解析与校验: 不连数据库、不访问上游、不读文件。盐与凭证的值不会被输出。
func runValidateConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "用法: akasha validate-config")
		return 2
	}
	if _, err := loadSettings(); err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "✓ 配置合法")
	return 0
}
