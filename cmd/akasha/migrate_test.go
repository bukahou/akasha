package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestRunMigrate_参数与配置 子命令只认 status / up; 缺连接串时说明缺什么, 不去连库。
func TestRunMigrate_参数与配置(t *testing.T) {
	for _, args := range [][]string{nil, {"down"}, {"up", "extra"}} {
		var out, errOut bytes.Buffer
		if code := runMigrate(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("参数 %q: 退出码 %d, 期望 2 并打印用法", args, code)
		}
	}

	t.Setenv("AKASHA_DB_DSN", "")
	var out, errOut bytes.Buffer
	if code := runMigrate([]string{"status"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "AKASHA_DB_DSN") {
		t.Errorf("连接串为空: 退出码 %d, 输出 %q; 期望 1 并指出 AKASHA_DB_DSN", code, errOut.String())
	}
}
