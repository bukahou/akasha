package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestDispatch ⭐ 第一个参数: 没有 → 启动服务; 已知子命令 → 执行它; help / -h / --help → 用法, 退出码 0;
// 其余 (拼错的子命令、像参数的东西) → 用法打到 stderr, 退出码 2, 不启动服务。
func TestDispatch(t *testing.T) {
	t.Run("不带参数: 启动服务", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if _, serve := dispatch(nil, &out, &errOut); !serve || out.Len()+errOut.Len() != 0 {
			t.Errorf("不带参数时 serve=%v, 输出 %q %q", serve, out.String(), errOut.String())
		}
	})
	t.Run("已知子命令: 执行它", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code, serve := dispatch([]string{"version"}, &out, &errOut)
		if serve || code != 0 || strings.TrimSpace(out.String()) != version {
			t.Errorf("version: serve=%v code=%d out=%q", serve, code, out.String())
		}
	})
	for _, arg := range []string{"help", "-h", "--help"} {
		t.Run(arg+": 用法, 退出码 0", func(t *testing.T) {
			var out, errOut bytes.Buffer
			code, serve := dispatch([]string{arg}, &out, &errOut)
			if serve || code != 0 {
				t.Fatalf("serve=%v code=%d", serve, code)
			}
			assertListsAll(t, out.String())
		})
	}
	for _, arg := range []string{"serve", "valdiate-config", "--addr=:9100", ""} {
		t.Run("不认识的 "+arg+": 退出码 2", func(t *testing.T) {
			var out, errOut bytes.Buffer
			code, serve := dispatch([]string{arg, "x"}, &out, &errOut)
			if serve || code != 2 || out.Len() != 0 {
				t.Fatalf("serve=%v code=%d stdout=%q", serve, code, out.String())
			}
			assertListsAll(t, errOut.String())
		})
	}
}

// assertListsAll 用法里列出了全部子命令。
func assertListsAll(t *testing.T, usage string) {
	t.Helper()
	if !strings.Contains(usage, "用法") {
		t.Errorf("没有用法: %q", usage)
	}
	for name := range subcommands {
		if !strings.Contains(usage, "  "+name+" ") {
			t.Errorf("用法里没有子命令 %q", name)
		}
	}
}
