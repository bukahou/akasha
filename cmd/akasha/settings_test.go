package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/login"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// setValidEnv 一份能通过全部校验的环境 (占位值, 一眼即假)。
func setValidEnv(t *testing.T) {
	t.Helper()
	for key, value := range map[string]string{
		"AKASHA_ISSUER":                 "https://akasha.example.test",
		"AKASHA_DB_DSN":                 "user:password@tcp(127.0.0.1:3306)/akasha?parseTime=True",
		"AKASHA_CLIENTS_FILE":           "./clients.yaml",
		"AKASHA_PAIRWISE_SALT":          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"AKASHA_GOOGLE_CLIENT_ID":       "placeholder-client-id",
		"AKASHA_GOOGLE_CLIENT_SECRET":   "placeholder-client-secret",
		"AKASHA_PUBLIC_KEY_SOURCE":      "",
		"AKASHA_REFRESH_REUSE_GRACE":    "",
		"AKASHA_OPERATOR_NAME":          "",
		"AKASHA_OPERATOR_CONTACT_EMAIL": "",
	} {
		t.Setenv(key, value)
	}
}

// TestLoadSettings_续期重用宽限 不配 = 不开; 写错、超出范围拒绝启动并指出变量名。
func TestLoadSettings_续期重用宽限(t *testing.T) {
	setValidEnv(t)
	for value, want := range map[string]time.Duration{"": 0, "0s": 0, "10s": 10 * time.Second, "1m": time.Minute} {
		t.Setenv("AKASHA_REFRESH_REUSE_GRACE", value)
		s, err := loadSettings()
		if err != nil || s.cfg.RefreshReuseGrace != want {
			t.Errorf("%q → %v (%v), 期望 %v", value, s, err, want)
		}
	}
	for _, value := range []string{"10", "on", "-10s", "61s", "10ms", "1h"} {
		t.Setenv("AKASHA_REFRESH_REUSE_GRACE", value)
		if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "REFRESH_REUSE_GRACE") && !strings.Contains(err.Error(), "RefreshReuseGrace") {
			t.Errorf("%q: %v, 期望拒绝并指出是哪一项", value, err)
		}
	}
}

// TestLoadSettings_时长 写错的时长在这里就拒绝并指出变量名: validate-config 说合法而启动不了, 等于没有自查。
func TestLoadSettings_时长(t *testing.T) {
	setValidEnv(t)
	for _, c := range []struct{ key, value string }{
		{"AKASHA_ACCESS_TOKEN_TTL", "-1h"}, {"AKASHA_ACCESS_TOKEN_TTL", "48h"}, {"AKASHA_ID_TOKEN_TTL", "0s"}, {"AKASHA_REFRESH_TTL", "-720h"},
		{"AKASHA_AUTH_CODE_TTL", "60m"}, {"AKASHA_FEDERATION_TTL", "1ms"}, {"AKASHA_FEDERATION_TTL", "-10m"}, {"AKASHA_FEDERATION_TTL", "8760h"},
	} {
		t.Run(c.key+"="+c.value, func(t *testing.T) {
			t.Setenv(c.key, c.value)
			if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), c.key) {
				t.Errorf("%v, 期望拒绝并指出变量名", err)
			}
		})
	}
	for _, value := range []string{"1m", "1h", ""} {
		t.Setenv("AKASHA_FEDERATION_TTL", value)
		if _, err := loadSettings(); err != nil {
			t.Errorf("AKASHA_FEDERATION_TTL=%q: %v", value, err)
		}
	}
}

// TestLoadSettings_连接串 少了 parseTime、解析不了的拒绝并指出变量名; 说明里不带连接串的内容 (里面有口令)。
func TestLoadSettings_连接串(t *testing.T) {
	setValidEnv(t)
	for name, dsn := range map[string]string{
		"没有 parseTime":  "someone:placeholder-pw@tcp(127.0.0.1:3306)/akasha?charset=utf8mb4&loc=UTC",
		"parseTime 关着":  "someone:placeholder-pw@tcp(127.0.0.1:3306)/akasha?parseTime=false",
		"解析不了":          "someone:placeholder-pw@127.0.0.1:3306/akasha?parseTime=True",
		"漏了斜杠, 没有库名那一段": "someone:placeholder-pw@tcp(127.0.0.1:3306)?parseTime=True",
		"写错的参数在后面":      "someone:placeholder-pw@tcp(127.0.0.1:3306)/akasha?parseTime=True&timeout=abc",
		"写错的参数在前面":      "someone:placeholder-pw@tcp(127.0.0.1:3306)/akasha?loc=Nowhere&parseTime=True",
	} {
		t.Setenv("AKASHA_DB_DSN", dsn)
		_, err := loadSettings()
		if err == nil || !strings.Contains(err.Error(), "AKASHA_DB_DSN") || strings.Contains(err.Error(), "placeholder-pw") {
			t.Errorf("%s: %v", name, err)
		}
		if strings.HasPrefix(name, "写错的参数") && err != nil && strings.Contains(err.Error(), "缺 parseTime") {
			t.Errorf("%s: 写了 parseTime, 却说没写: %v", name, err)
		}
	}
}

// TestLoadSettings_公钥集来源 不配 = 以数据库为准 (默认); 三种写法都认; 写错拒绝启动
// (validate-config 与启动共用同一个函数, 所以 validate-config 也会报)。
func TestLoadSettings_公钥集来源(t *testing.T) {
	setValidEnv(t)
	t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", "")
	// 空串在 env 库里等于没配, 取默认值
	s, err := loadSettings()
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if s.keySource != keys.SourceDatabase {
		t.Errorf("不配时是 %v, 期望 database", s.keySource)
	}

	for value, want := range map[string]keys.KeySetSource{"database": keys.SourceDatabase, "compare": keys.SourceCompare, "mounted": keys.SourceMounted} {
		t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", value)
		s, err := loadSettings()
		if err != nil || s.keySource != want {
			t.Errorf("%q → %v (%v)", value, s, err)
		}
	}

	t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", "file")
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "AKASHA_PUBLIC_KEY_SOURCE") {
		t.Errorf("写错的取值: %v, 期望拒绝并指出变量名", err)
	}
}

// TestLoadSettings_限流 默认打开、默认值放宽; 写错的阈值拒绝启动并指出变量名 (关掉时也校验);
// 关掉后不建任何限流器。
func TestLoadSettings_限流(t *testing.T) {
	setValidEnv(t)
	s, err := loadSettings()
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	r := s.rateLimits
	if !r.enabled || r.maxKeys != 10000 || r.token != (ratelimit.Rule{Rate: 20, Burst: 200}) ||
		r.client != (ratelimit.Rule{Rate: 20, Burst: 200}) || r.browser != (ratelimit.Rule{Rate: 10, Burst: 100}) {
		t.Errorf("默认值不对: %+v", r)
	}
	limits, client, err := r.build()
	if err != nil || limits.Token.Limiter == nil || limits.Token.Reject == nil || limits.Userinfo.Limiter == nil ||
		limits.Public.Limiter == nil || limits.Browser.Limiter == nil || client == nil {
		t.Errorf("打开时每一类都要有限流器, /token 要有 JSON 的超限响应: %+v %v %v", limits, client, err)
	}

	for key, value := range map[string]string{
		"AKASHA_RATE_LIMIT_TOKEN_RATE":     "0",
		"AKASHA_RATE_LIMIT_CLIENT_RATE":    "-1",
		"AKASHA_RATE_LIMIT_BROWSER_BURST":  "0",
		"AKASHA_RATE_LIMIT_USERINFO_BURST": "-5",
		"AKASHA_RATE_LIMIT_PUBLIC_RATE":    "NaN",
		"AKASHA_RATE_LIMIT_MAX_KEYS":       "0",
	} {
		t.Run(key, func(t *testing.T) {
			setValidEnv(t)
			t.Setenv(key, value)
			for _, enabled := range []string{"true", "false"} {
				t.Setenv("AKASHA_RATE_LIMIT_ENABLED", enabled)
				prefix := key[:strings.LastIndex(key, "_")]
				if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), prefix) {
					t.Errorf("enabled=%s %s=%s: %v, 期望拒绝并指出变量名", enabled, key, value, err)
				}
			}
		})
	}

	// 不是数字: 配置库解析时就拒绝 (错误里是字段名, 与其余配置项相同)
	setValidEnv(t)
	t.Setenv("AKASHA_RATE_LIMIT_TOKEN_BURST", "many")
	if _, err := loadSettings(); err == nil {
		t.Error("不是数字的阈值应当拒绝启动")
	}

	setValidEnv(t)
	t.Setenv("AKASHA_RATE_LIMIT_TOKEN_BURST", "200")
	t.Setenv("AKASHA_RATE_LIMIT_ENABLED", "false")
	s, err = loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	limits, client, err = s.rateLimits.build()
	if err != nil || limits.Token.Limiter != nil || limits.Userinfo.Limiter != nil || limits.Public.Limiter != nil ||
		limits.Browser.Limiter != nil || client != nil {
		t.Errorf("关掉时不该建限流器: %+v %v %v", limits, client, err)
	}
}

// TestLoadSettings_可信代理 都不配 = 不读请求头; 只配一项、网段写坏拒绝启动。
func TestLoadSettings_可信代理(t *testing.T) {
	setValidEnv(t)
	if s, err := loadSettings(); err != nil || s.proxy != nil {
		t.Fatalf("都不配: %v %v", s, err)
	}
	t.Setenv("AKASHA_TRUSTED_PROXY_HEADER", "X-Forwarded-For")
	t.Setenv("AKASHA_TRUSTED_PROXY_NETWORKS", "203.0.113.0/24, 2001:db8::/32")
	if s, err := loadSettings(); err != nil || s.proxy == nil {
		t.Fatalf("两项都配: %v %v", s, err)
	}
	for name, env := range map[string][2]string{
		"只配头":   {"X-Forwarded-For", ""},
		"只配网段":  {"", "203.0.113.0/24"},
		"网段写坏":  {"X-Forwarded-For", "203.0.113.0/24,not-a-cidr"},
		"信任所有人": {"X-Forwarded-For", "0.0.0.0/0"},
	} {
		t.Setenv("AKASHA_TRUSTED_PROXY_HEADER", env[0])
		t.Setenv("AKASHA_TRUSTED_PROXY_NETWORKS", env[1])
		if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "AKASHA_TRUSTED_PROXY") {
			t.Errorf("%s: %v, 期望拒绝并指出变量名", name, err)
		}
	}
}

// TestLoadSettings_追踪 只读标准 OTEL_*: 不配不启用; 配了端点启用; 不支持的导出器或协议拒绝启动
// (validate-config 同样报)。
func TestLoadSettings_追踪(t *testing.T) {
	setValidEnv(t)
	for _, k := range []string{"OTEL_SDK_DISABLED", "OTEL_TRACES_EXPORTER", "OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"} {
		t.Setenv(k, "")
	}
	if s, err := loadSettings(); err != nil || s.tracing.Enabled() {
		t.Fatalf("不配: %v %v", s, err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.example.test:4317")
	if s, err := loadSettings(); err != nil || !s.tracing.Enabled() {
		t.Fatalf("配了端点: %v %v", s, err)
	}
	t.Setenv("OTEL_TRACES_EXPORTER", "zipkin")
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "OTEL_TRACES_EXPORTER") {
		t.Errorf("不支持的导出器: %v, 期望拒绝并指出变量名", err)
	}
}

// TestLoadSettings_部署者信息 名称与联系邮箱进页面文案 (登录页与隐私页由同一份文案渲染);
// 邮箱写错时启动与 validate-config 都拒绝, 并指出变量名。
func TestLoadSettings_部署者信息(t *testing.T) {
	setValidEnv(t)
	t.Setenv("AKASHA_OPERATOR_NAME", "Example Org")
	t.Setenv("AKASHA_OPERATOR_CONTACT_EMAIL", "contact@example.test")
	s, err := loadSettings()
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	h, err := login.NewHandler(login.Deps{Bundle: s.bundle, SafeNext: func(string) bool { return false }, StartURL: federation.StartURL})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/privacy", nil))
	if body := w.Body.String(); !strings.Contains(body, "Example Org") || !strings.Contains(body, "mailto:contact@example.test") {
		t.Error("配置的部署者名称或邮箱没有进页面")
	}

	t.Setenv("AKASHA_OPERATOR_CONTACT_EMAIL", "Example <contact@example.test>")
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "AKASHA_OPERATOR_CONTACT_EMAIL") {
		t.Errorf("写错的邮箱: %v, 期望拒绝并指出变量名", err)
	}
	var out, errOut bytes.Buffer
	if code := runValidateConfig(nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "AKASHA_OPERATOR_CONTACT_EMAIL") {
		t.Errorf("validate-config 对写错的邮箱: 退出码 %d, %q", code, errOut.String())
	}
}
