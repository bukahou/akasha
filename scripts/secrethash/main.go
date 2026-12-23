// secrethash 运维小工具: client_secret → clients.yaml 里 secret_hash 的 SHA-256 存法
// ("sha256:" + 64 位十六进制)。
//
// secret 从标准输入读, 不经命令行参数 —— 参数会留在 shell 历史与进程列表里。
// 只去掉结尾的换行; 输出只有哈希, 不回显 secret。
//
// 用法:
//
//	read -rs SECRET && printf '%s' "$SECRET" | go run ./scripts/secrethash; unset SECRET
//
// ⚠️ SHA-256 存法只适用于高强度随机的 secret (例如 openssl rand -hex 32)。从哈希看不出
// secret 的强度, 这里是唯一能检查的地方: 短于 client.MinSHA256SecretLength 个字符的拒绝。
// 人编的或较短的 secret 仍用 bcrypt (scripts/bcryptgen)。
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/scripts/internal/secretinput"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	secret, err := readSecret(args, in)
	if err != nil {
		fmt.Fprintln(errOut, "✗", err)
		return 1
	}
	fmt.Fprintln(out, client.SHA256SecretHash(secret))
	return 0
}

var errTooShort = fmt.Errorf("secret 短于 %d 个字符: SHA-256 存法只适用于高强度随机串 (例如 openssl rand -hex 32); 较短的 secret 请继续用 bcrypt", client.MinSHA256SecretLength)

// readSecret 读一行 secret (见 secretinput), 检查长度。错误信息里不带输入的内容。
func readSecret(args []string, in io.Reader) (string, error) {
	secret, err := secretinput.ReadSecret(args, in)
	if err != nil {
		return "", err
	}
	if len(secret) < client.MinSHA256SecretLength {
		return "", errTooShort
	}
	return secret, nil
}
