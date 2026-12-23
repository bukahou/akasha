// bcryptgen 运维小工具: client_secret → clients.yaml 里 secret_hash 的 bcrypt 存法。给人编的或较短的 secret 用;
// 高强度随机的 secret 用 scripts/secrethash (核对起来便宜得多)。
//
// ⚠️ 它与"用户密码"无关 —— akasha 不做本地密码认证, users 表没有 password 列。这里的 bcrypt 只服务于 client_secret。
//
// secret 从标准输入读, 不经命令行参数 (参数会留在 shell 历史与进程列表里); 输出只有哈希。
//
// 用法:
//
//	read -rs SECRET && printf '%s' "$SECRET" | go run ./scripts/bcryptgen; unset SECRET
package main

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/scripts/internal/secretinput"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(errOut, "✗ 不收参数: secret 从标准输入读, 写在命令行上会留在 shell 历史里 (刚才写上的那一个宜换掉)")
		return 2
	}
	secret, err := secretinput.ReadSecret(in)
	if err != nil {
		fmt.Fprintln(errOut, "✗", err)
		return 1
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		fmt.Fprintln(errOut, "✗ 生成失败:", err)
		return 1
	}
	fmt.Fprintln(out, string(hash))
	return 0
}
