package main

import (
	"fmt"
	"io"

	"github.com/bukahou/akasha/internal/client"
)

// version 程序的版本号, 构建时注入: go build -ldflags "-X main.version=v1.2.3"。
// 没注入时是 dev。启动日志与 akasha version 打印它。
var version = "dev"

// subcommands akasha <子命令> [参数…]: 子命令 → 处理函数 (拿到子命令之后的参数, 返回进程退出码)。
//
// 退出码: 0 成功; 1 出错; 2 用法不对 (同时打印用法)。参数个数不对时一律按用法不对退出,
// 不落到服务启动 —— 少给一个参数的自查命令不能悄悄变成启动一个服务。
// 第一个参数不是这里的子命令时按服务启动。
var subcommands = map[string]func(args []string, stdout, stderr io.Writer) int{
	"version":            runVersion,
	"validate-clients":   runValidateClients,
	"validate-resources": runValidateResources,
	"validate-config":    runValidateConfig,
	"migrate":            runMigrate,
	"public-keys":        runPublicKeys,
	"account":            runAccount,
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
