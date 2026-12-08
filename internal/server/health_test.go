package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 探针分层配错不会报错, 只会在真出故障时反应错误 —— 而那时没人会想到
// "是探针配错了"。这组测试把两个端点的语义差别钉死。

func healthMux(checks ...Check) *http.ServeMux {
	mux := http.NewServeMux()
	NewHealth(checks...).Register(mux)
	return mux
}

func get(mux *http.ServeMux, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// TestLiveness_IgnoresDependencies ⭐ liveness 绝不能查外部依赖。
//
// 查了会导致: 数据库挂掉 → 所有 Pod 的 liveness 失败 → K8s 把它们全部重启。
// 既救不了数据库, 还会在它恢复时制造一波冷启动。
func TestLiveness_IgnoresDependencies(t *testing.T) {
	// 注入一个必然失败的检查项 —— liveness 应当完全无视它
	mux := healthMux(Check{Name: "database", Probe: func(context.Context) error {
		return errors.New("数据库已挂")
	}})

	if code := get(mux, "/healthz").Code; code != http.StatusOK {
		t.Errorf("/healthz 返回 %d, 期望 200\n"+
			"  liveness 查了依赖 = 数据库故障时所有 Pod 被重启一遍", code)
	}
}

// TestHealth_只有两个探针路径 探针只有 /healthz 与 /readyz; 别的路径 (含旧的 /health) 不是探针。
func TestHealth_只有两个探针路径(t *testing.T) {
	mux := healthMux()
	for path, want := range map[string]int{"/healthz": http.StatusOK, "/readyz": http.StatusOK, "/health": http.StatusNotFound} {
		if code := get(mux, path).Code; code != want {
			t.Errorf("%s 返回 %d, 期望 %d", path, code, want)
		}
	}
}

// TestReadiness_FailsOnBrokenDependency 就绪必须真的查, 且指名道姓。
func TestReadiness_FailsOnBrokenDependency(t *testing.T) {
	mux := healthMux(
		Check{Name: "signing-key", Probe: func(context.Context) error { return nil }},
		Check{Name: "database", Probe: func(context.Context) error { return errors.New("connection refused") }},
	)

	w := get(mux, "/readyz")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz 返回 %d, 期望 503 —— 依赖不可用时 Pod 必须被摘出负载均衡", w.Code)
	}
	if !strings.Contains(w.Body.String(), "database") {
		t.Errorf("响应体 = %q, 应当指出是哪一项没就绪", w.Body.String())
	}
}

// TestReadiness_NeverLeaksErrorDetail 响应体只给检查项名字, 不回显错误。
//
// 探针端点在集群里是可达的, 而数据库错误里可能带 DSN 片段 (主机名、用户名)。
func TestReadiness_NeverLeaksErrorDetail(t *testing.T) {
	// 用 RFC 2606 保留的 .invalid 域, 让它一眼可辨是假的 ——
	// 这串东西会随代码进公开仓, 长得像真凭证会白白触发扫描器告警,
	// 也可能让读到的人以为泄漏了什么。
	const secret = "user:REDACTED@tcp(db.example.invalid:3306)"
	mux := healthMux(Check{Name: "database", Probe: func(context.Context) error {
		return errors.New("dial failed: " + secret)
	}})

	if body := get(mux, "/readyz").Body.String(); strings.Contains(body, secret) {
		t.Errorf("就绪响应回显了错误详情, 其中含连接串: %q", body)
	}
}

// TestReadiness_AllPass 全部通过才算就绪。
func TestReadiness_AllPass(t *testing.T) {
	mux := healthMux(
		Check{Name: "database", Probe: func(context.Context) error { return nil }},
		Check{Name: "signing-key", Probe: func(context.Context) error { return nil }},
	)
	if w := get(mux, "/readyz"); w.Code != http.StatusOK {
		t.Errorf("/readyz 返回 %d, 期望 200", w.Code)
	}
}

// TestHealth_NoStore 探针响应不该被任何中间层缓存 —— 缓存住就等于探针失效。
func TestHealth_NoStore(t *testing.T) {
	mux := healthMux()
	for _, path := range []string{"/healthz", "/readyz"} {
		if cc := get(mux, path).Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s 的 Cache-Control = %q, 期望 no-store —— 被缓存的探针等于没有探针", path, cc)
		}
	}
}

// TestReadiness_OptionalCheck 非必需项没通过: 仍是 200, 响应体标明是哪一项;
// 必需项没通过照旧 503 (非必需项不会把它盖住)。
func TestReadiness_OptionalCheck(t *testing.T) {
	ok := func(context.Context) error { return nil }
	down := func(context.Context) error { return errors.New("上游不可达") }

	w := get(healthMux(
		Check{Name: "database", Probe: ok},
		Check{Name: "upstream-google", Optional: true, Probe: down},
	), "/readyz")
	if w.Code != http.StatusOK || w.Body.String() != "ready (degraded: upstream-google)" {
		t.Errorf("非必需项未通过: %d %q, 期望 200 并标明 upstream-google", w.Code, w.Body.String())
	}

	// 阳性对照: 非必需项通过时与没有它一样
	w = get(healthMux(
		Check{Name: "database", Probe: ok},
		Check{Name: "upstream-google", Optional: true, Probe: ok},
	), "/readyz")
	if w.Code != http.StatusOK || w.Body.String() != "ready" {
		t.Errorf("全部通过: %d %q", w.Code, w.Body.String())
	}

	// 必需项未通过: 503, 不因为非必需项排在前面而被忽略
	w = get(healthMux(
		Check{Name: "upstream-google", Optional: true, Probe: down},
		Check{Name: "database", Probe: down},
	), "/readyz")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "database") {
		t.Errorf("必需项未通过: %d %q, 期望 503 并指出 database", w.Code, w.Body.String())
	}
}
