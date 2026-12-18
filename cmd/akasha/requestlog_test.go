package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestRequestLogs_库里的日志带请求编号 ⭐ 身份内核 (pkg/idp) 经注入的 logger 写的请求内日志, 在完整装配的
// akasha 里 (全局中间件 + 与生产相同的日志 handler) 带上请求编号与来源地址, 与响应头里的请求编号一致。
// 协议端点与上游往返各取一条。
func TestRequestLogs_库里的日志带请求编号(t *testing.T) {
	host := startAkasha(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	for _, tc := range []struct {
		path, msg string
	}{
		// 认不出客户端: 无法回投, 在本站显示 (op 的日志)
		{"/authorize?" + url.Values{"response_type": {"code"}, "client_id": {"conformance-unknown"},
			"redirect_uri": {"https://unknown.example.test/cb"}}.Encode(), "authorize 请求不合法且无法回投"},
		// 没有往返状态的回调 (federation 的日志)
		{"/federation/google/callback?code=x&state=y", "上游回调没有走完, 回到登录页"},
	} {
		resp, err := client.Get(host.target.Issuer + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		requestID := resp.Header.Get("X-Request-Id")
		if requestID == "" {
			t.Fatalf("%s: 响应没有请求编号", tc.path)
		}
		found := false
		sc := bufio.NewScanner(strings.NewReader(host.logs.String()))
		for sc.Scan() {
			var rec map[string]any
			if json.Unmarshal(sc.Bytes(), &rec) != nil || rec["msg"] != tc.msg || rec["request_id"] != requestID {
				continue
			}
			found = true
			if ip, _ := rec["client_ip"].(string); ip == "" {
				t.Errorf("%q 这条日志没有来源地址: %s", tc.msg, sc.Text())
			}
		}
		if !found {
			t.Errorf("没有找到带请求编号 %s 的 %q 日志:\n%s", requestID, tc.msg, host.logs)
		}
	}
}
