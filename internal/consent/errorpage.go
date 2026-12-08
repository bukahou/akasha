package consent

import (
	"net/http"

	"github.com/bukahou/akasha/internal/i18n"
)

// ErrorPages 授权流程里只能在本站显示的错误页 (多语言), 给协议核心用。
//
// 与同意页 (Handler) 分开建: 协议核心先建、同意页后建 (同意页要协议核心的能力),
// 错误页要在协议核心之前就有。
type ErrorPages struct {
	bundle *i18n.Bundle
	pages  *i18n.Templates
}

func NewErrorPages(bundle *i18n.Bundle) (*ErrorPages, error) {
	if bundle == nil {
		return nil, errMissingDeps
	}
	pages, err := bundle.ParseTemplates(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &ErrorPages{bundle: bundle, pages: pages}, nil
}

// ClientMetadataUnavailable 按网址认的客户端取不到说明文档或文档不合格。语言: 先 ui_locales,
// 再浏览器语言, 最后默认语言。
func (p *ErrorPages) ClientMetadataUnavailable(w http.ResponseWriter, r *http.Request, status int, uiLocales string) {
	lang := p.bundle.Negotiate(uiLocales, r.Header.Get("Accept-Language"))
	noStore(w)
	p.pages.Render(w, status, lang, "message.html", messagePageData{MessageKey: "authorize.client_unavailable"})
}
