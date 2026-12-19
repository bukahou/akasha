package consent

import (
	"fmt"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/i18n"
)

// NoticePages 只能在本站显示的提示页 (多语言, 模板 message.html): 一句说明, 可带一行细节。
//
// 全站的提示页都由它渲染, 只有这一份实现: 同意页与「已授权的应用」页自己的提示 (失效、出错),
// 以及经装配方注入给协议核心 (授权请求不合法、按网址认的客户端不可用、已登出、服务器出错) 与
// 联邦流程 (不支持的登录方式、服务器出错) 的那几种 —— 它们不依赖本包, 各自声明需要的接口。
//
// 与同意页 (Handler) 分开建: 协议核心先建、同意页后建 (同意页要协议核心的能力),
// 提示页要在协议核心之前就有。
//
// 语言: 先 uiLocales (授权请求或登出请求里的 ui_locales, 可空), 再浏览器语言, 最后默认语言。
type NoticePages struct {
	bundle *i18n.Bundle
	pages  *i18n.Templates
}

// noticeKeys 提示页用到的全部文案键。键是代码给的, 模板解析时核对不到, 所以构造时逐个核对。
var noticeKeys = append([]string{
	keyServerError, keyClientUnavailable, keyAuthorizeInvalid, keyLoggedOut, keyUnknownProvider,
	"consent.expired", "consent.invalid", "apps.expired",
}, signInFailedKeys()...)

// signInFailedStatus 内置时上游登录没成功的提示页: 原因码 → 状态码。文案与登录页的提示相同
// (键 login.error.<原因码>)。
var signInFailedStatus = map[string]int{
	"cancelled":    http.StatusBadRequest,
	"state":        http.StatusBadRequest,
	"upstream":     http.StatusBadGateway,
	"unavailable":  http.StatusServiceUnavailable,
	"banned":       http.StatusForbidden,
	"not_admitted": http.StatusForbidden,
	"internal":     http.StatusInternalServerError,
}

func signInFailedKeys() []string {
	keys := make([]string, 0, len(signInFailedStatus))
	for reason := range signInFailedStatus {
		keys = append(keys, "login.error."+reason)
	}
	return keys
}

const (
	keyServerError       = "common.server_error"
	keyClientUnavailable = "authorize.client_unavailable"
	keyAuthorizeInvalid  = "authorize.invalid"
	keyLoggedOut         = "logout.done"
	keyUnknownProvider   = "federation.unknown_provider"
)

func NewNoticePages(bundle *i18n.Bundle) (*NoticePages, error) {
	if bundle == nil {
		return nil, errMissingDeps
	}
	pages, err := bundle.ParseTemplates(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return newNoticePages(bundle, pages)
}

// newNoticePages 用已经解析好的模板 (同意页与提示页共用一份)。
func newNoticePages(bundle *i18n.Bundle, pages *i18n.Templates) (*NoticePages, error) {
	for _, l := range bundle.Languages() {
		for _, key := range noticeKeys {
			if !l.Has(key) {
				return nil, fmt.Errorf("提示页的文案缺少键 %s (%s)", key, l.Tag())
			}
		}
	}
	return &NoticePages{bundle: bundle, pages: pages}, nil
}

// ClientMetadataUnavailable 按网址认的客户端取不到说明文档或文档不合格: 这时它的回调地址还不可信,
// 不能回跳, 只能告诉用户。status 由调用方定 (暂时性的 503, 其余 400)。
func (p *NoticePages) ClientMetadataUnavailable(w http.ResponseWriter, r *http.Request, status int, uiLocales string) {
	p.render(w, r, status, uiLocales, keyClientUnavailable, "")
}

// AuthorizeInvalid 授权请求不合法且不能回投 (认不出客户端, 或回调地址不在它的登记里), 400。
// detail 是给开发者看的协议错误 (英文), 显示在说明下面。
func (p *NoticePages) AuthorizeInvalid(w http.ResponseWriter, r *http.Request, uiLocales, detail string) {
	p.render(w, r, http.StatusBadRequest, uiLocales, keyAuthorizeInvalid, detail)
}

// LoggedOut 已登出 (RP 发起的登出没有回跳时), 200。
func (p *NoticePages) LoggedOut(w http.ResponseWriter, r *http.Request, uiLocales string) {
	p.render(w, r, http.StatusOK, uiLocales, keyLoggedOut, "")
}

// ServerError 服务器出错、又没有更合适的去处时, 500。
func (p *NoticePages) ServerError(w http.ResponseWriter, r *http.Request, uiLocales string) {
	p.render(w, r, http.StatusInternalServerError, uiLocales, keyServerError, "")
}

// UnknownProvider 联邦端点里不认识的上游名, 404。
func (p *NoticePages) UnknownProvider(w http.ResponseWriter, r *http.Request) {
	p.render(w, r, http.StatusNotFound, "", keyUnknownProvider, "")
}

// SignInFailed 内置时上游登录没成功、应用又没有接手时的提示页。reason 是联邦流程的原因码;
// 认不得的按服务器出错处理。
func (p *NoticePages) SignInFailed(w http.ResponseWriter, r *http.Request, reason string) {
	status, ok := signInFailedStatus[reason]
	if !ok {
		p.ServerError(w, r, "")
		return
	}
	p.render(w, r, status, "", "login.error."+reason, "")
}

// messagePageData 提示页的模板数据。
type messagePageData struct {
	MessageKey string
	Detail     string
}

func (p *NoticePages) render(w http.ResponseWriter, r *http.Request, status int, uiLocales, key, detail string) {
	lang := p.bundle.Negotiate(uiLocales, r.Header.Get("Accept-Language"))
	noStore(w)
	p.pages.Render(w, status, lang, "message.html", messagePageData{MessageKey: key, Detail: detail})
}
