// Package login 托管柜台页: 登录入口、说明页、隐私政策。
package login

import (
	"embed"
	"net/http"

	"github.com/bukahou/akasha/internal/i18n"
)

//go:embed templates/*.html
var templateFS embed.FS

// renderer 页面模板的加载与渲染 (模板 embed 进二进制, 部署无外部文件依赖)。
// 每种语言各解析一份, 文案按键从 i18n 取。
type renderer struct {
	pages *i18n.Templates
}

func newRenderer(bundle *i18n.Bundle) (*renderer, error) {
	pages, err := bundle.ParseTemplates(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &renderer{pages: pages}, nil
}

// loginPageData 登录页模板数据。
type loginPageData struct {
	ErrorMsg string
	// Providers 已注册的上游与按钮文案
	Providers []providerButton
	// ClientName 目标应用的展示名 (clients.name)。空串时不渲染那一行。
	//
	// ★ 反钓鱼: 攻击者诱导你点一个看似 atlhyper 的链接, 页面上却写着 geass ——
	// 那一刻是用户唯一能察觉的机会。所以它不只是 UX。
	ClientName string
}

// providerButton 一个上游的登录按钮。
type providerButton struct {
	Href  string // 这个上游的登录入口 (带着 next)
	Label string // 按钮文案
}

// providerDisplayName 上游名 → 按钮上的品牌名。未知 provider 原样显示, 不至于渲染出空按钮。
var providerDisplayName = map[string]string{
	"google": "Google",
	"github": "GitHub",
}

func providerButtons(lang *i18n.Language, providers []string, next string, startURL func(provider, next string) string) []providerButton {
	out := make([]providerButton, 0, len(providers))
	for _, p := range providers {
		name, ok := providerDisplayName[p]
		if !ok {
			name = p
		}
		out = append(out, providerButton{Href: startURL(p, next), Label: lang.Textf("login.provider", name)})
	}
	return out
}

func (rd *renderer) renderLogin(w http.ResponseWriter, lang *i18n.Language, status int, data loginPageData) {
	rd.pages.Render(w, status, lang, "login.html", data)
}

// noticePageData 根路径说明页的模板数据。
type noticePageData struct {
	// Authenticated 用户刚完成了一次上游认证, 但没有应用在等这个结果
	// (在登录页没有 next 就点了上游按钮)。需要额外解释一句为什么"没反应"。
	Authenticated bool
	// AuthorizedAppsURL 「已授权的应用」页的地址; 空串时不显示链接
	AuthorizedAppsURL string
}

func (rd *renderer) renderNotice(w http.ResponseWriter, lang *i18n.Language, data noticePageData) {
	rd.pages.Render(w, http.StatusOK, lang, "notice.html", data)
}

func (rd *renderer) renderPrivacy(w http.ResponseWriter, lang *i18n.Language) {
	rd.pages.Render(w, http.StatusOK, lang, "privacy.html", nil)
}
