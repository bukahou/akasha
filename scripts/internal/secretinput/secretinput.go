// Package secretinput 运维小工具从标准输入读一个 secret。不经命令行参数 —— 参数会留在 shell 历史与进程列表里。
package secretinput

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxInput 读标准输入的上限: secret 不会有这么长, 超了说明输入接错了。
const maxInput = 4096

var (
	ErrArguments   = errors.New("不收参数: secret 从标准输入读, 写在命令行上会留在 shell 历史里 (刚才写上的那一个宜换掉)")
	ErrTooLong     = fmt.Errorf("输入超过 %d 字节: 标准输入只应是 secret 本身", maxInput)
	ErrMultiLine   = errors.New("输入有多行: 标准输入只应是一行 secret")
	ErrSurrounding = errors.New("secret 首尾有空白字符, 多半是粘贴时带进来的; 请只输入 secret 本身")
	ErrEmpty       = errors.New("没有输入: secret 从标准输入读")
)

// ReadSecret 读一行 secret, 只去掉结尾的换行。args 是命令行参数 (不含程序名), 有就拒绝。错误信息里不带输入的内容。
func ReadSecret(args []string, in io.Reader) (string, error) {
	if len(args) != 0 {
		return "", ErrArguments
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil {
		return "", fmt.Errorf("读标准输入失败: %w", err)
	}
	if len(raw) > maxInput {
		return "", ErrTooLong
	}
	secret := strings.TrimRight(string(raw), "\r\n")
	switch {
	case secret == "":
		return "", ErrEmpty
	case strings.ContainsAny(secret, "\r\n"):
		return "", ErrMultiLine
	case strings.TrimSpace(secret) != secret:
		return "", ErrSurrounding
	}
	return secret, nil
}
