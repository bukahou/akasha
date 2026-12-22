package signinapp

import (
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 第三方登录入口 (sociallogin) 交给应用的两个钩子: 成功、失败。往返本身 (出发、回调、核对) 在入口里。

// afterSocialSignIn 第三方登录入口核对完回调、账号可用 (第一次登录时已建好号): 记登录、建应用自己的会话、回到 next。
//
// 先建、再审 (Config.SocialNeedsApproval): 给不给会话每次都看应用自己记的审批状态 (它在建号的那条插入里写好, 见
// SocialAccounts.createInTx)。s.Created 不能当依据, 只拿来选提示的措辞: 同一个新身份并发登录时只有一次为 true, 建好号之后
// 应用这一步出错或进程退出, 下一次登录也是 false。
func (a *App) afterSocialSignIn(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
	approved, err := a.users.socialApproved(r.Context(), s.User.ID)
	if err != nil {
		a.serverError(w, r, "读审批状态", err)
		return
	}
	if !approved {
		m := message{Title: "等管理员批准", Detail: "这个账号还没有批准, 批准之后再来登录。", LinkURL: "/", LinkText: "回首页"}
		if s.Created {
			m.Detail = "账号已经建好, 管理员批准之后就能登录。"
		}
		a.renderMessage(w, r, http.StatusForbidden, m)
		return
	}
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
