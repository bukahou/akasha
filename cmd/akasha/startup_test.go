package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestLogStartupFailure 装配的某一步失败时记的那条日志: msg 是那一步的, 那一步的字段在前、
// err 在最后 —— 与 slog.Error(msg, 字段…, "err", err) 逐字相同。包了一层的错误同样认得出。
func TestLogStartupFailure(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	cause := errors.New("文件不合法")
	logStartupFailure(failStartup("client 注册表加载失败", cause, "path", "/etc/akasha/clients.yaml"))
	logStartupFailure(fmt.Errorf("外层: %w", failStartup("初始化签名密钥失败", cause)))
	logStartupFailure(cause)

	want := strings.Join([]string{
		`{"level":"ERROR","msg":"client 注册表加载失败","path":"/etc/akasha/clients.yaml","err":"文件不合法"}`,
		`{"level":"ERROR","msg":"初始化签名密钥失败","err":"文件不合法"}`,
		`{"level":"ERROR","msg":"启动失败","err":"文件不合法"}`,
	}, "\n") + "\n"
	if buf.String() != want {
		t.Errorf("日志:\n%s\n期望:\n%s", buf.String(), want)
	}
	if !errors.Is(failStartup("x", cause), cause) {
		t.Error("包装后认不出原因")
	}
}
