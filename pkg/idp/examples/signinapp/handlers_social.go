package signinapp

import (
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 第三方登录入口 (sociallogin) 交给应用的两个钩子: 成功、失败。往返本身 (出发、回调、核对) 在入口里。

// afterSocialSignIn 第三方登录入口核对完回调、账号可用 (第一次登录时已建好号): 记登录、建应用自己的会话、回到 next。
// s.Created = 这次刚建的号 (要「先建、再审」的应用在这里记「待审批」)。
func (a *App) afterSocialSignIn(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
	if err := a.users.LogSignIn(r.Context(), s.User.ID, KindSocial, s.At); err != nil {
		a.serverError(w, r, "记登录", err)
		return
	}
	a.sessions.start(w, r, appSession{UserID: s.User.ID, Kind: KindSocial, Upstream: s.Upstream, At: s.At})
	redirectNext(w, r, s.Next)
}

// socialFailed 第三方登录没成功: 按原因码画提示。
func (a *App) socialFailed(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
	m := message{Title: "登录没有成功", LinkURL: "/login", LinkText: "回到登录"}
	status := http.StatusBadRequest
	switch f.Reason {
	case federation.ReasonCancelled:
		m.Detail = "已取消。"
	case federation.ReasonBanned:
		status, m.Detail = http.StatusForbidden, "这个账号不能用了。"
	case federation.ReasonNotAdmitted:
		status, m.Detail = http.StatusForbidden, "这个账号不能在这里注册。"
	case federation.ReasonUnavailable:
		status, m.Detail = http.StatusServiceUnavailable, "暂时用不了这种登录方式, 稍后再试。"
	case federation.ReasonUpstream:
		status, m.Detail = http.StatusBadGateway, "登录服务出错了, 再试一次。"
	case federation.ReasonInternal:
		status, m.Detail = http.StatusInternalServerError, "出错了, 稍后再试。"
	default:
		m.Detail = "登录过程失效了, 再试一次。"
	}
	m.Detail += " (" + f.Reason + ")"
	a.renderMessage(w, r, status, m)
}
