package op

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bukahou/akasha/internal/i18n/i18ntest"
)

// TestPages_基准 协议核心自己显示给人看的页面: 已登出页, 不能回投的授权错误。
// 完整输出存在 testdata/golden/ (比对与改写见 i18ntest)。
func TestPages_基准(t *testing.T) {
	f := newFlowFixture(t)
	for _, c := range []struct {
		file, target string
		status       int
	}{
		{"logged-out.zh-CN.html", "/end_session", http.StatusOK},
		{"authorize-invalid.zh-CN.txt", "/authorize?" + authorizeQuery(flowClient{id: "unknown-app"}, appA.redirect(), verifierA).Encode(),
			http.StatusBadRequest},
	} {
		t.Run(c.file, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, c.target, nil)
			r.Header.Set("Accept-Language", "zh-CN")
			f.mux.ServeHTTP(w, r)
			if w.Code != c.status {
				t.Errorf("状态码 %d, 期望 %d", w.Code, c.status)
			}
			i18ntest.AssertGolden(t, "testdata/golden/"+c.file, w.Body.Bytes())
		})
	}
}
