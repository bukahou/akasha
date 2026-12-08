package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/i18n"
)

// zhGoldenCases 切换到按键取文案之前, 中文页面在这些请求下的完整输出存在
// testdata/zh-golden/ (用切换前的模板生成)。
var zhGoldenCases = []struct {
	file, target string
	deps         Deps
}{
	{"login.html", "/login", Deps{Providers: []string{"google"}}},
	{"login-full.html", "/login?error=cancelled&next=%2Fauthorize%3Fclient_id%3Dexample-app%26state%3Da%22b",
		Deps{Providers: []string{"google", "github", "example"}, ClientName: func(context.Context, string) string {
			return "示例应用 <Example & \"Co\">"
		}}},
	{"login-banned.html", "/login?error=banned", Deps{Providers: []string{"google"}}},
	{"login-error-state.html", "/login?error=state", Deps{Providers: []string{"google"}}},
	{"login-error-upstream.html", "/login?error=upstream", Deps{Providers: []string{"google"}}},
	{"login-error-internal.html", "/login?error=internal", Deps{Providers: []string{"google"}}},
	{"notice.html", "/", Deps{}},
	{"notice-authed.html", "/?authenticated=1", Deps{}},
	{"privacy.html", "/privacy", Deps{}},
}

// htmlLangAttr <html lang="…"> —— 切换后它跟着语言标签走, 是唯一允许与基准不同的地方。
var htmlLangAttr = regexp.MustCompile(`<html lang="[^"]*">`)

// TestZhPages_与切换前逐字相同 ⭐ 中文页面改成按键取文案后, 输出与切换前逐字节相同
// (只有 <html lang> 的值换成了语言标签)。这三页在每一次登录的路径上。
func TestZhPages_与切换前逐字相同(t *testing.T) {
	for _, c := range zhGoldenCases {
		t.Run(c.file, func(t *testing.T) {
			want, err := os.ReadFile("testdata/zh-golden/" + c.file)
			if err != nil {
				t.Fatalf("读基准失败: %v", err)
			}
			w := renderWith(newTestHandler(t, c.deps), c.target, "zh-CN,zh;q=0.9")
			got := w.Body.String()
			if lang := htmlLangAttr.FindString(got); lang != `<html lang="zh-CN">` {
				t.Errorf("html 的 lang = %s, 期望 zh-CN", lang)
			}
			got = htmlLangAttr.ReplaceAllString(got, "<html>")
			wantS := htmlLangAttr.ReplaceAllString(string(want), "<html>")
			if got != wantS {
				t.Errorf("中文输出与切换前不同:\n%s", firstDiff(wantS, got))
			}
		})
	}
}

// firstDiff 指出第一处不同的行, 便于定位。
func firstDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return "第 " + itoa(i+1) + " 行\n  期望: " + w + "\n  实际: " + g
		}
	}
	return "(逐行相同, 差在结尾)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func renderWith(h *Handler, target, acceptLanguage string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.Register(mux)
	r := httptest.NewRequest(http.MethodGet, target, nil)
	if acceptLanguage != "" {
		r.Header.Set("Accept-Language", acceptLanguage)
	}
	mux.ServeHTTP(w, r)
	return w
}

// langMarkers 每种语言页面上必然出现、别的语言里不会出现的文字 (用来判断没有串语言)。
var langMarkers = map[string]struct{ privacy, login, notice string }{
	"zh-CN": {"我们获取哪些信息", "akasha 不保存密码", "这里是身份中枢"},
	"ja":    {"取得する情報", "akasha はパスワードを保存しません", "ここは ID の中継サービス"},
	"en":    {"What we collect", "Sign-in is handled entirely by", "This is an identity service"},
}

// TestPages_三种语言 每页按 Accept-Language 出对应语言, 不露键名, 不串语言。
func TestPages_三种语言(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, Deps{Bundle: bundle, Providers: []string{"google"},
		ClientName: func(context.Context, string) string { return "Example App" }})
	for _, lang := range bundle.Languages() {
		tag := lang.Tag()
		marks := langMarkers[tag]
		for _, p := range []struct{ target, mark string }{
			{"/login?error=cancelled&next=%2Fauthorize%3Fclient_id%3Dx", marks.login},
			{"/", marks.notice},
			{"/privacy", marks.privacy},
		} {
			w := renderWith(h, p.target, tag)
			body := w.Body.String()
			if !strings.Contains(body, p.mark) {
				t.Errorf("%s %s: 没有出现该语言的文案 %q", tag, p.target, p.mark)
			}
			if got := w.Header().Get("Content-Language"); got != tag {
				t.Errorf("%s %s: Content-Language = %q", tag, p.target, got)
			}
			if !strings.Contains(w.Header().Get("Vary"), "Accept-Language") {
				t.Errorf("%s %s: 页面随语言变化却没带 Vary: Accept-Language", tag, p.target)
			}
			assertNoKeyLeak(t, tag+" "+p.target, body)
			for other, om := range langMarkers {
				if other == tag {
					continue
				}
				for _, m := range []string{om.login, om.notice, om.privacy} {
					if strings.Contains(body, m) {
						t.Errorf("%s %s: 混进了 %s 的文案 %q", tag, p.target, other, m)
					}
				}
			}
		}
	}
}

// assertNoKeyLeak 页面上不应露出文案键名 (缺键时 Text 会把键原样返回)。
func assertNoKeyLeak(t *testing.T, what, body string) {
	t.Helper()
	for _, prefix := range []string{"login.", "notice.", "privacy.", "common.", "brand.", "consent.", "apps.", "scope."} {
		if i := strings.Index(body, prefix); i >= 0 {
			// 排除 URL / 样式里正常出现的片段: 键名前后紧挨的是文字或标签边界
			ctx := body[max(0, i-20):min(len(body), i+40)]
			if regexp.MustCompile(`[>\s]` + regexp.QuoteMeta(prefix) + `[a-z_0-9.]+[<\s]`).MatchString(ctx) {
				t.Errorf("%s: 页面露出了文案键 …%s…", what, ctx)
			}
		}
	}
}

// TestLoginPage_ui_locales优先于浏览器语言 应用把自己界面的语言经 ui_locales 带过来时,
// 登录页按它显示, 不按浏览器语言。
func TestLoginPage_ui_locales优先于浏览器语言(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, Deps{Bundle: bundle, Providers: []string{"google"},
		UILocales: func(next string) string {
			if strings.Contains(next, "ui_locales=ja") {
				return "ja"
			}
			return ""
		}})
	ja := renderWith(h, "/login?next=%2Fauthorize%3Fui_locales%3Dja", "zh-CN")
	if !strings.Contains(ja.Body.String(), langMarkers["ja"].login) {
		t.Error("带 ui_locales=ja 的登录页没有显示日文")
	}
	// 对照: 没带 ui_locales 时按浏览器语言
	zh := renderWith(h, "/login?next=%2Fauthorize%3Fclient_id%3Dx", "zh-CN")
	if !strings.Contains(zh.Body.String(), langMarkers["zh-CN"].login) {
		t.Error("没带 ui_locales 时没有按浏览器语言显示中文")
	}
	// 不合法的 next 不读 ui_locales (与不查应用名同理)
	bad := renderWith(h, "/login?next=https%3A%2F%2Fevil.test%2F%3Fui_locales%3Dja", "zh-CN")
	if strings.Contains(bad.Body.String(), langMarkers["ja"].login) {
		t.Error("不合法的 next 里的 ui_locales 也被采用了")
	}
}

// TestLoginPage_认不出语言时用默认语言 默认语言由部署者配置。
func TestLoginPage_认不出语言时用默认语言(t *testing.T) {
	for _, def := range []string{"en", "ja", "zh-CN"} {
		bundle, err := i18n.NewBundle(def)
		if err != nil {
			t.Fatal(err)
		}
		h := newTestHandler(t, Deps{Bundle: bundle, Providers: []string{"google"}})
		w := renderWith(h, "/login", "fr-CH, de;q=0.8")
		if !strings.Contains(w.Body.String(), langMarkers[def].login) {
			t.Errorf("默认语言 %s: 浏览器语言认不出时没有用它", def)
		}
	}
}

// TestPrivacyPage_说明授权记录 隐私页要说明会记录授权过哪些应用, 并指向查看与撤销的页面。
func TestPrivacyPage_说明授权记录(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, Deps{Bundle: bundle})
	for tag, want := range map[string]string{"zh-CN": "授权记录", "ja": "許可の記録", "en": "Authorization records"} {
		body := renderWith(h, "/privacy", tag).Body.String()
		if !strings.Contains(body, want) || !strings.Contains(body, `href="/account/authorized-apps"`) {
			t.Errorf("%s 的隐私页没有说明授权记录或没有链接", tag)
		}
	}
}

// TestLoginPage_上游暂不可用 上游还没准备好时, 登录页用三种语言说明"暂时无法登录",
// next 照常保留在按钮上 (稍后直接重试)。对照: 不认识的原因码不显示错误块。
func TestLoginPage_上游暂不可用(t *testing.T) {
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, Deps{Bundle: bundle, Providers: []string{"google"}})
	for tag, want := range map[string]string{
		"zh-CN": "暂时无法登录, 请稍后再试",
		"ja":    "現在ログインできません。しばらくしてからもう一度お試しください",
		"en":    "Sign-in is temporarily unavailable. Please try again later.",
	} {
		body := renderWith(h, "/login?error=unavailable&next=%2Fauthorize%3Fclient_id%3Dx", tag).Body.String()
		if !strings.Contains(body, `<div class="error">`+want+`</div>`) {
			t.Errorf("%s: 登录页没有显示暂不可用的说明", tag)
		}
		if !strings.Contains(body, `href="/federation/google/start?next=%2Fauthorize%3Fclient_id%3Dx"`) {
			t.Errorf("%s: 按钮上没有保留 next", tag)
		}
		assertNoKeyLeak(t, tag+" unavailable", body)
	}
	if body := renderWith(h, "/login?error=no-such-reason", "en").Body.String(); strings.Contains(body, `<div class="error">`) {
		t.Error("不认识的原因码也显示了错误块")
	}
}
