package federation

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/server"
)

// TestCallback_没走完的回调留痕带请求上下文 回调没走完时记一条固定事件名的日志, 带上请求编号与
// 来源地址 (经全局中间件与日志 handler); state 校验失败记 Warn。日志里没有 code 与 state 的值。
func TestCallback_没走完的回调留痕带请求上下文(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(&buf, nil))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	f := newFedFixture(t, nil)
	h := server.Wrap(f.mux, server.Options{})
	callback := func(query string, withCookie bool) string {
		r := httptest.NewRequest(http.MethodGet, "/federation/fake/callback?"+query, nil)
		r.RemoteAddr = "198.51.100.4:5000"
		if withCookie {
			for _, c := range f.cookies {
				r.AddCookie(c)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Header().Get(server.RequestIDHeader)
	}
	const code = "code-value-not-for-logs"
	stateID := callback("code="+code+"&state="+f.state, false) // 缺 cookie: 登录 CSRF 的形态
	cancelID := callback("error=access_denied&state="+f.state, true)

	if strings.Contains(buf.String(), code) || strings.Contains(buf.String(), f.state) {
		t.Errorf("日志里出现了 code 或 state 的值: %s", buf.String())
	}
	got := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == eventCallbackFailed {
			got[m["reason"].(string)] = m
		}
	}
	for reason, want := range map[string]struct{ level, id string }{
		ReasonState:     {"WARN", stateID},
		ReasonCancelled: {"INFO", cancelID},
	} {
		m := got[reason]
		if m == nil {
			t.Errorf("没有 reason=%s 的 %s 日志: %s", reason, eventCallbackFailed, buf.String())
			continue
		}
		if m["level"] != want.level || m["request_id"] != want.id || m["client_ip"] != "198.51.100.4" || m["provider"] != "fake" {
			t.Errorf("reason=%s 的日志不对: %v", reason, m)
		}
	}
}
