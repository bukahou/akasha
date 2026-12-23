package storage_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// TestReplay_安全事件带请求上下文 重放这类安全事件 (记在存储层) 用的是请求的 ctx:
// 经全局中间件后带上这次请求的编号与来源地址。用真实的 GrantStore (本包共用的临时库, 行带测试标记)。
func TestReplay_安全事件带请求上下文(t *testing.T) {
	e := grantStoreEnv(storagetest.Open(t))(t)
	token := e.InsertRefresh(t, "replay-ctx", "family-replay-ctx", time.Now().Add(time.Hour))
	e.MustConsumeRefresh(t, token, "第一次")

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(&buf, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var replayErr error
	h := server.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, replayErr = e.Store.ConsumeRefresh(r.Context(), token, optest.AcceptRefresh)
	}), server.Options{})
	r := httptest.NewRequest(http.MethodPost, "/token", nil)
	r.RemoteAddr = "198.51.100.66:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !errors.Is(replayErr, op.ErrRefreshReplayed) {
		t.Fatalf("第二次应判为重放: %v", replayErr)
	}

	var event map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && strings.Contains(fmt.Sprint(m["msg"]), "重放") {
			event = m
		}
	}
	if event == nil {
		t.Fatalf("没有重放的安全事件日志: %s", buf.String())
	}
	if event["request_id"] != w.Header().Get(server.RequestIDHeader) || event["client_ip"] != "198.51.100.66" {
		t.Errorf("重放事件应带这次请求的编号与来源: %v", event)
	}
	if strings.Contains(buf.String(), token) {
		t.Error("日志里出现了 refresh 令牌")
	}
}
