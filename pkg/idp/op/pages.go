package op

import (
	"net/http"
)

// 给人看的页面 (浏览器顶级导航到的地方) 由注入的 NoticePages 渲染 (多语言);
// 没注入时回下面的纯文本。给程序的错误 (JSON、回投的 error_description) 不走这里。

// showAuthorizeInvalid 授权请求不合法且不能回投, 400。
func (h *Handler) showAuthorizeInvalid(w http.ResponseWriter, r *http.Request, uiLocales string, ae *AuthorizeError) {
	detail := ae.Code + ": " + ae.Desc
	if h.pages == nil {
		http.Error(w, "invalid authorization request: "+detail, http.StatusBadRequest)
		return
	}
	h.pages.AuthorizeInvalid(w, r, uiLocales, detail)
}

// showClientMetadataUnavailable 按网址认的客户端不可用, status 由调用方定。
func (h *Handler) showClientMetadataUnavailable(w http.ResponseWriter, r *http.Request, status int, uiLocales string) {
	if h.pages == nil {
		http.Error(w, "client metadata document is unavailable", status)
		return
	}
	h.pages.ClientMetadataUnavailable(w, r, status, uiLocales)
}

// showServerError 服务器出错且没有更合适的去处, 500。
func (h *Handler) showServerError(w http.ResponseWriter, r *http.Request, uiLocales string) {
	if h.pages == nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	h.pages.ServerError(w, r, uiLocales)
}

// loggedOutText 没注入页面时的已登出页。
const loggedOutText = "signed out\n"

// showLoggedOut 已登出页, 200。
func (h *Handler) showLoggedOut(w http.ResponseWriter, r *http.Request, uiLocales string) {
	if h.pages == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(loggedOutText))
		return
	}
	h.pages.LoggedOut(w, r, uiLocales)
}
