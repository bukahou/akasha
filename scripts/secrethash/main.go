// secrethash 运维小工具: client_secret → clients.yaml 里 secret_hash 的 SHA-256 存法
// ("sha256:" + 64 位十六进制)。
//
// secret 从标准输入读, 不经命令行参数 —— 参数会留在 shell 历史与进程列表里。
// 只去掉结尾的换行; 输出只有哈希, 不回显 secret。
//
// 用法:
//
//	read -rs SECRET && printf '%s' "$SECRET" | go run ./scripts/secrethash; unset SECRET
//	go run ./scripts/secrethash < <只含 secret 的文件>
//
// ⚠️ SHA-256 存法只适用于高强度随机的 secret (例如 openssl rand -hex 32)。从哈希看不出
// secret 的强度, 这里是唯一能检查的地方: 短于 client.MinSHA256SecretLength 个字符的拒绝。
// 人编的或较短的 secret 仍用 bcrypt (scripts/bcryptgen)。
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bukahou/akasha/internal/client"
)

// maxSecretInput 读标准输入的上限: secret 不会有这么长, 超了说明输入接错了。
const maxSecretInput = 4096

func main() {
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr))
}

func run(in io.Reader, out, errOut io.Writer) int {
	secret, err := readSecret(in)
	if err != nil {
		fmt.Fprintln(errOut, "✗", err)
		return 1
	}
	fmt.Fprintln(out, client.SHA256SecretHash(secret))
	return 0
}

var (
	errInputTooLong = fmt.Errorf("输入超过 %d 字节: 标准输入只应是 secret 本身", maxSecretInput)
	errMultiLine    = errors.New("输入有多行: 标准输入只应是一行 secret")
	errSurrounding  = errors.New("secret 首尾有空白字符, 多半是粘贴时带进来的; 请只输入 secret 本身")
	errTooShort     = fmt.Errorf("secret 短于 %d 个字符: SHA-256 存法只适用于高强度随机串 (例如 openssl rand -hex 32); 较短的 secret 请继续用 bcrypt", client.MinSHA256SecretLength)
)

// readSecret 读一行 secret, 去掉结尾的换行, 检查长度。错误信息里不带输入的内容。
func readSecret(in io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(in, maxSecretInput+1))
	if err != nil {
		return "", fmt.Errorf("读标准输入失败: %w", err)
	}
	if len(raw) > maxSecretInput {
		return "", errInputTooLong
	}
	secret := strings.TrimRight(string(raw), "\r\n")
	switch {
	case strings.ContainsAny(secret, "\r\n"):
		return "", errMultiLine
	case strings.TrimSpace(secret) != secret:
		return "", errSurrounding
	case len(secret) < client.MinSHA256SecretLength:
		return "", errTooShort
	}
	return secret, nil
}
