package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/i18n/i18ntest"
)

// goldenCases 页面基准: 这些请求下的完整输出存在 testdata/golden/<名字>.<语言>.html
// (比对与改写见 i18ntest)。
type goldenCase struct {
	name, lang, target string
	deps               Deps
}

// goldenCases 部署者没配名称与联系邮箱时; operatorGoldenCases 配了时 (testOperator)。
var goldenCases = []goldenCase{
	{"login", "zh-CN", "/login", Deps{Providers: []string{"google"}}},
	{"login-full", "zh-CN", loginFullTarget, loginFullDeps},
	{"login-full", "ja", loginFullTarget, loginFullDeps},
	{"login-full", "en", loginFullTarget, loginFullDeps},
	{"login-banned", "zh-CN", "/login?error=banned", Deps{Providers: []string{"google"}}},
	{"login-error-state", "zh-CN", "/login?error=state", Deps{Providers: []string{"google"}}},
	{"login-error-upstream", "zh-CN", "/login?error=upstream", Deps{Providers: []string{"google"}}},
	{"login-error-internal", "zh-CN", "/login?error=internal", Deps{Providers: []string{"google"}}},
	{"notice", "zh-CN", "/", Deps{}},
	{"notice-authed", "zh-CN", "/?authenticated=1", Deps{}},
	{"privacy", "zh-CN", "/privacy", Deps{}},
	{"privacy", "ja", "/privacy", Deps{}},
	{"privacy", "en", "/privacy", Deps{}},
}

var operatorGoldenCases = []goldenCase{
	{"login-operator", "zh-CN", "/login", Deps{Providers: []string{"google"}}},
	{"notice-operator", "zh-CN", "/", Deps{}},
	{"privacy-operator", "zh-CN", "/privacy", Deps{}},
	{"privacy-operator", "ja", "/privacy", Deps{}},
	{"privacy-operator", "en", "/privacy", Deps{}},
}

// testOperator 配了部署者名称与联系邮箱时 (占位值)。
var testOperator = i18n.Operator{Name: "Example Org", ContactEmail: "contact@example.test"}

// withOperator 用带部署者信息的文案。
func withOperator(t *testing.T, d Deps, op i18n.Operator) Deps {
	t.Helper()
	bundle, err := i18n.NewBundle("zh-CN")
	if err != nil {
		t.Fatal(err)
	}
	d.Bundle = bundle.WithOperator(op)
	return d
}

// 登录页上能出现的东西都出现一次: 错误提示、目标应用名 (带要转义的字符)、几个上游按钮。
const loginFullTarget = "/login?error=cancelled&next=%2Fauthorize%3Fclient_id%3Dexample-app%26state%3Da%22b"

var loginFullDeps = Deps{Providers: []string{"google", "github", "example"}, ClientName: func(context.Context, string) string {
	return "示例应用 <Example & \"Co\">"
}}

// TestPages_基准 ⭐ 页面输出与基准逐字节相同。
func TestPages_基准(t *testing.T) {
	run := func(c goldenCase, deps Deps) {
		t.Run(c.name+"."+c.lang, func(t *testing.T) {
			w := renderWith(newTestHandler(t, deps), c.target, c.lang)
			if got := w.Header().Get("Content-Language"); got != c.lang {
				t.Errorf("Content-Language = %q, 期望 %s", got, c.lang)
			}
			i18ntest.AssertGolden(t, "testdata/golden/"+c.name+"."+c.lang+".html", w.Body.Bytes())
		})
	}
	for _, c := range goldenCases {
		run(c, c.deps)
	}
	for _, c := range operatorGoldenCases {
		run(c, withOperator(t, c.deps, testOperator))
	}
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

// TestPages_部署者信息 ⭐ 部署者名称与联系邮箱来自配置: 配了才出现; 没配时用不指名的说法,
// 「发邮件至…」整句不显示。值一律经 html/template 转义 (名称里的尖括号、引号不会变成标记)。
func TestPages_部署者信息(t *testing.T) {
	tricky := i18n.Operator{Name: `Ex<b>"am"&ple</b>`, ContactEmail: "contact@example.test"}
	contact := map[string]string{
		"zh-CN": "请发邮件至",
		"ja":    "メールでご連絡ください",
		"en":    "or with any question about this policy, email",
	}
	for _, lang := range []string{"zh-CN", "ja", "en"} {
		configured := newTestHandler(t, withOperator(t, Deps{Providers: []string{"google"}}, tricky))
		privacy := renderWith(configured, "/privacy", lang).Body.String()
		if !strings.Contains(privacy, `<a href="mailto:contact@example.test">contact@example.test</a>`) ||
			!strings.Contains(privacy, contact[lang]) {
			t.Errorf("%s: 配了邮箱, 隐私页却没有联系方式", lang)
		}
		for _, page := range []string{privacy, renderWith(configured, "/login", lang).Body.String(), renderWith(configured, "/", lang).Body.String()} {
			if strings.Contains(page, "<b>") || !strings.Contains(page, "Ex&lt;b&gt;&#34;am&#34;&amp;ple&lt;/b&gt;") {
				t.Errorf("%s: 部署者名称没出现, 或没有转义", lang)
			}
		}

		bare := newTestHandler(t, Deps{Providers: []string{"google"}})
		privacy = renderWith(bare, "/privacy", lang).Body.String()
		if strings.Contains(privacy, "mailto:") || strings.Contains(privacy, contact[lang]) {
			t.Errorf("%s: 没配邮箱, 隐私页仍有「发邮件至」那一句", lang)
		}
		for _, page := range []string{privacy, renderWith(bare, "/login", lang).Body.String(), renderWith(bare, "/", lang).Body.String()} {
			assertNoKeyLeak(t, lang+" 没配部署者信息", page)
			if strings.Contains(page, "%!") {
				t.Errorf("%s: 文案的占位没填上", lang)
			}
		}
	}
}

// 邮箱夹在 Cloudflare 认的那一对注释里 (否则页面到访客手里时已被它换成占位文字); 邮箱本身照旧转义。
func TestPrivacy_邮箱不让邮箱混淆改写(t *testing.T) {
	for _, tag := range []string{"zh-CN", "ja", "en"} {
		h := newTestHandler(t, withOperator(t, Deps{}, i18n.Operator{Name: "Example", ContactEmail: `a&"<b>@example.test`}))
		body := renderWith(h, "/privacy", tag).Body.String()
		if strings.Contains(body, "<b>@") {
			t.Fatalf("%s: 邮箱没有转义", tag)
		}
		mails := strings.Count(body, "mailto:")
		kept := regexp.MustCompile(`<!--email_off--><a href="mailto:[^"<>]*">a&amp;[^<>]*@example\.test</a><!--/email_off-->`).FindAllString(body, -1)
		if mails == 0 || len(kept) != mails || strings.Count(body, "email_off-->") != 2*mails {
			t.Errorf("%s: %d 处邮箱, 夹在注释里的 %d 处", tag, mails, len(kept))
		}
	}
}
