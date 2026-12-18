package consent

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/i18n/i18ntest"
)

// 页面基准: 下面这些请求的完整输出存在 testdata/golden/<名字>.<语言>.html (比对与改写见 i18ntest)。
// 同意编号与防跨站令牌每次随机, 比对前换成固定的占位。

var (
	ticketValue = regexp.MustCompile(`name="ticket" value="[0-9a-f]+"`)
	csrfValue   = regexp.MustCompile(`name="csrf" value="[0-9a-f]+"`)
)

func stableBody(w *httptest.ResponseRecorder) []byte {
	b := ticketValue.ReplaceAll(w.Body.Bytes(), []byte(`name="ticket" value="0000000000000000"`))
	return csrfValue.ReplaceAll(b, []byte(`name="csrf" value="00000000"`))
}

func assertPage(t *testing.T, w *httptest.ResponseRecorder, name, lang string, status int) {
	t.Helper()
	if w.Code != status {
		t.Errorf("%s.%s: 状态码 %d, 期望 %d", name, lang, w.Code, status)
	}
	if got := w.Header().Get("Content-Language"); got != lang {
		t.Errorf("%s.%s: Content-Language = %q", name, lang, got)
	}
	i18ntest.AssertGolden(t, "testdata/golden/"+name+"."+lang+".html", stableBody(w))
}

// TestPages_基准 同意页 (三种语言)、已授权的应用页 (一行 / 空)、提示页、本站错误页。
func TestPages_基准(t *testing.T) {
	t.Run("consent", func(t *testing.T) {
		for _, lang := range []string{"zh-CN", "ja", "en"} {
			f := newFixture(t)
			id, c := f.ask(t, "42")
			assertPage(t, f.show(id, lang, c), "consent", lang, http.StatusOK)
		}
	})
	t.Run("apps", func(t *testing.T) {
		f := newFixture(t)
		at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
		if err := f.store.Insert(t.Context(), &Record{UserID: "42", ClientID: "tp", Resource: "https://api.example.test/mcp",
			Scope: "api.read api.write", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		assertPage(t, f.apps("zh-CN", f.signIn(t, "42")), "apps", "zh-CN", http.StatusOK)
		assertPage(t, f.apps("zh-CN", f.signIn(t, "7")), "apps-empty", "zh-CN", http.StatusOK)
	})
	t.Run("message", func(t *testing.T) {
		f := newFixture(t)
		assertPage(t, f.show("not-a-ticket", "zh-CN"), "message", "zh-CN", http.StatusBadRequest)
	})
	// 注入给协议核心与联邦流程的提示页 (已登出页与授权错误页的基准在 op 包, 经协议端点渲染)
	f := newFixture(t)
	pages, err := NewNoticePages(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		status int
		show   func(w http.ResponseWriter, r *http.Request)
	}{
		{"client-unavailable", http.StatusBadRequest, func(w http.ResponseWriter, r *http.Request) {
			pages.ClientMetadataUnavailable(w, r, http.StatusBadRequest, "")
		}},
		{"server-error", http.StatusInternalServerError, func(w http.ResponseWriter, r *http.Request) { pages.ServerError(w, r, "") }},
		{"unknown-provider", http.StatusNotFound, pages.UnknownProvider},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Accept-Language", "zh-CN")
			c.show(w, r)
			assertPage(t, w, c.name, "zh-CN", c.status)
		})
	}
}
