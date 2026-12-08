package op

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bukahou/akasha/internal/consent"
	"github.com/bukahou/akasha/internal/i18n"
	"github.com/bukahou/akasha/internal/i18n/i18ntest"
)

// TestPages_基准 协议核心显示给人看的页面 (与装配处一样由 consent 的提示页渲染): 已登出页,
// 不能回投的授权错误。完整输出存在 testdata/golden/ (比对与改写见 i18ntest)。
func TestPages_基准(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := consent.NewNoticePages(bundle)
	if err != nil {
		t.Fatal(err)
	}
	f := newFlowFixtureWith(t, newMemGrantStore(), func(d *HandlerDeps) { d.Pages = pages })
	invalid := "/authorize?" + authorizeQuery(flowClient{id: "unknown-app"}, appA.redirect(), verifierA).Encode()
	for _, c := range []struct {
		name, lang, target string
		status             int
	}{
		{"logged-out", "zh-CN", "/end_session", http.StatusOK},
		{"logged-out", "ja", "/end_session", http.StatusOK},
		{"logged-out", "en", "/end_session", http.StatusOK},
		{"authorize-invalid", "zh-CN", invalid, http.StatusBadRequest},
	} {
		t.Run(c.name+"."+c.lang, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, c.target, nil)
			r.Header.Set("Accept-Language", c.lang)
			f.mux.ServeHTTP(w, r)
			if w.Code != c.status || w.Header().Get("Content-Language") != c.lang {
				t.Errorf("状态码 %d、Content-Language %q, 期望 %d、%s", w.Code, w.Header().Get("Content-Language"), c.status, c.lang)
			}
			i18ntest.AssertGolden(t, "testdata/golden/"+c.name+"."+c.lang+".html", w.Body.Bytes())
		})
	}
}
