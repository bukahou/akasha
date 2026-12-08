package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/federation"
	"github.com/bukahou/akasha/internal/i18n"
)

func newTestHandler(t *testing.T, deps Deps) *Handler {
	t.Helper()
	if deps.Bundle == nil {
		// 默认语言取中文: 这一组测试写于页面只有中文的时候, 不带 Accept-Language 的请求照旧看到中文
		bundle, err := i18n.NewBundle("zh-CN")
		if err != nil {
			t.Fatalf("加载界面文案失败: %v", err)
		}
		deps.Bundle = bundle
	}
	if deps.SafeNext == nil {
		deps.SafeNext = func(n string) bool { return strings.HasPrefix(n, "/authorize?") }
	}
	if deps.StartURL == nil {
		// 与装配处相同: 上游登录入口的地址由联邦流程生成
		deps.StartURL = federation.StartURL
	}
	h, err := NewHandler(deps)
	if err != nil {
		t.Fatalf("构造登录页失败: %v", err)
	}
	return h
}

func render(h *Handler, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.Register(mux)
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

// TestLoginPage_ShowsDestination ⭐ 登录页必须告诉用户"你正在登录到哪"。
//
// 这不只是 UX。攻击者诱导你点一个看似 atlhyper 的链接, 页面上却写着 geass ——
// 那一刻是用户唯一能察觉的机会。schema 注释早就承诺了这一行, 一直没兑现。
func TestLoginPage_ShowsDestination(t *testing.T) {
	h := newTestHandler(t, Deps{
		Providers:  []string{"google"},
		ClientName: func(context.Context, string) string { return "Geass 影视库" },
	})

	body := render(h, "/login?next=%2Fauthorize%3Fclient_id%3Dgeass").Body.String()
	if !strings.Contains(body, "Geass 影视库") {
		t.Error("登录页没有显示目标应用名 —— 用户无从判断自己在登录到哪")
	}
}

// TestLoginPage_NoDestinationWithoutName 拿不到名字时页面照常, 只是少一行。
func TestLoginPage_NoDestinationWithoutName(t *testing.T) {
	h := newTestHandler(t, Deps{
		Providers:  []string{"google"},
		ClientName: func(context.Context, string) string { return "" },
	})

	w := render(h, "/login?next=%2Fauthorize%3Fclient_id%3Dgeass")
	if w.Code != http.StatusOK {
		t.Errorf("返回 %d, 期望 200 —— 名字拿不到绝不能让登录页失败", w.Code)
	}
	if strings.Contains(w.Body.String(), "继续前往") {
		t.Error("名字为空时仍渲染了'继续前往'那一行")
	}
}

// TestLoginPage_SkipsLookupForUnsafeNext ⭐ 不合法的 next 不得触发反查。
//
// 反查要查数据库。拿一个没过白名单的 next 去查, 等于让任意构造的 client_id
// 都能触发一次数据库查询 —— 一个免费的放大面。
func TestLoginPage_SkipsLookupForUnsafeNext(t *testing.T) {
	called := false
	h := newTestHandler(t, Deps{
		Providers: []string{"google"},
		ClientName: func(context.Context, string) string {
			called = true
			return "不该被查到"
		},
	})

	render(h, "/login?next=https%3A%2F%2Fevil.test%2Fsteal")
	if called {
		t.Error("非法 next 触发了 client 反查 —— 任意构造的 client_id 都能打一次数据库")
	}
}

// TestLoginPage_EscapesClientName 名字来自数据库, 但仍须转义。
//
// clients.name 由管理员手写, 不是用户输入 —— 但"可信来源"不等于"格式安全",
// 而 html/template 的自动转义正是防这类疏忽的。这条确认它没被 template.HTML 绕过。
func TestLoginPage_EscapesClientName(t *testing.T) {
	h := newTestHandler(t, Deps{
		Providers:  []string{"google"},
		ClientName: func(context.Context, string) string { return `<script>alert(1)</script>` },
	})

	body := render(h, "/login?next=%2Fauthorize%3Fclient_id%3Dx").Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("client 名字被原样注入页面 —— html/template 的自动转义被绕过了")
	}
}

// TestLoginPage_UnsafeNextNotRendered 非法 next 不得出现在按钮 href 里。
func TestLoginPage_UnsafeNextNotRendered(t *testing.T) {
	h := newTestHandler(t, Deps{Providers: []string{"google"}})

	body := render(h, "/login?next=https%3A%2F%2Fevil.test%2Fsteal").Body.String()
	if strings.Contains(body, "evil.test") {
		t.Error("非法 next 出现在了页面里 —— 开放重定向")
	}
}

// TestPrivacyPage_Served 隐私政策页是 Google 同意屏幕「正式版」的发布前提 ——
// 它 404 了, 品牌页上的链接就失效, 发布状态随时可能被 Google 打回。
func TestPrivacyPage_Served(t *testing.T) {
	w := render(newTestHandler(t, Deps{}), "/privacy")
	if w.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200", w.Code)
	}
	// "按邮箱": 页面须说明申请了邮箱的应用之间仍可比对 —— 只说"标识互不相同"会让人以为完全无法关联。
	// 联系邮箱由部署者配置, 见 TestPages_部署者信息
	for _, want := range []string{"隐私政策", "openid", "按邮箱"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("隐私政策页缺少 %q", want)
		}
	}
}

// TestPrivacyPage_LinkedFromPages 登录页与说明页都要能点到隐私政策。
func TestPrivacyPage_LinkedFromPages(t *testing.T) {
	h := newTestHandler(t, Deps{Providers: []string{"google"}})
	for _, target := range []string{"/login", "/"} {
		if body := render(h, target).Body.String(); !strings.Contains(body, `href="/privacy"`) {
			t.Errorf("%s 页面没有隐私政策链接", target)
		}
	}
}

// TestLoginPage_上游入口与说明页的地址来自注入 上游登录入口的路径属于联邦流程, 由装配方注入;
// 说明页的地址 (认证完没有应用在等时去的) 由本包生成, 联邦流程经注入拿到。
func TestLoginPage_上游入口与说明页的地址来自注入(t *testing.T) {
	h := newTestHandler(t, Deps{Providers: []string{"google"},
		StartURL: func(provider, next string) string { return "/elsewhere/" + provider + "?n=" + next }})
	body := render(h, "/login?next=%2Fauthorize%3Fx%3D1").Body.String()
	if !strings.Contains(body, `href="/elsewhere/google?n=/authorize?x=1"`) {
		t.Errorf("按钮的地址不是注入的那个:\n%s", body)
	}
	if _, err := NewHandler(Deps{Bundle: h.deps.Bundle, SafeNext: h.deps.SafeNext}); err == nil {
		t.Error("没给上游入口的地址也建成了")
	}

	// 说明页的地址: 带上它, 说明页显示「已验证但没有应用在等」
	u, err := url.Parse(AuthenticatedURL())
	if err != nil {
		t.Fatal(err)
	}
	if got := render(h, u.String()).Body.String(); !strings.Contains(got, `<div class="ok">`) {
		t.Errorf("AuthenticatedURL (%s) 打开的说明页没有那句提示", u)
	}
}

// 说明页底部链到「已授权的应用」页: 地址由装配方注入, 没注入时不显示这个链接。
func TestNotice_已授权的应用入口(t *testing.T) {
	const appsURL = "/account/authorized-apps"
	withLink := render(newTestHandler(t, Deps{AuthorizedAppsURL: appsURL}), "/").Body.String()
	if !strings.Contains(withLink, `<a href="`+appsURL+`">已授权的应用</a>`) {
		t.Errorf("注入了地址, 说明页应当有通往已授权的应用页的链接:\n%s", withLink)
	}
	without := render(newTestHandler(t, Deps{}), "/").Body.String()
	if strings.Contains(without, appsURL) || strings.Contains(without, "已授权的应用") {
		t.Errorf("没注入地址, 说明页不应出现这个链接:\n%s", without)
	}
	if !strings.Contains(without, `href="/privacy"`) {
		t.Errorf("隐私政策的链接应当还在:\n%s", without)
	}
}
