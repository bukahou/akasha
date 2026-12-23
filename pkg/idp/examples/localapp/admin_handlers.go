package localapp

import (
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 管理面 (access 令牌 + 管理员角色 + 近期认证)。管理员不替别人定口令: 建号不带口令, 重置是「发起」—— 发一个一次性的
// 设定码, 本人凭「登录名 + 码」自己设 (/setup/accept)。没配发信时设定码交回给管理员 (只这一次), 由管理员经别的渠道转交;
// 别的管理员的设定码不交回 (交回就等于接管那个管理员), 只发到本人的邮箱。

func (a *App) adminCreate(w http.ResponseWriter, r *http.Request, _ principal) {
	var req struct {
		Username, Email, Name string
		EmailVerified         bool `json:"email_verified"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	id, err := a.accounts.Admin.CreateAccount(r.Context(), localaccount.AdminCreate{
		Username: req.Username, Email: req.Email, EmailVerified: req.EmailVerified, Name: req.Name, AppData: appData{Role: RoleMember},
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusCreated, map[string]string{"user_id": string(id)})
}

// adminSetupCode 发一个设定码: reason = invite (新建的账号) 或 reset (发起重置); revoke_now = 立即去掉旧口令并踢掉全部会话
// (怀疑口令泄露时用 —— 不用「下次登录必须改口令」: 那挡不住已经拿到旧口令的人)。delivery 默认 return (交回给管理员)。
func (a *App) adminSetupCode(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		UserID    string `json:"user_id"`
		Reason    string
		Delivery  string
		RevokeNow bool `json:"revoke_now"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	delivery := localaccount.SetupReturn
	if req.Delivery != "" {
		delivery = localaccount.SetupDelivery(req.Delivery)
	}
	if target := account.UserID(req.UserID); delivery == localaccount.SetupReturn && target != p.Auth.UserID {
		role, err := a.users.Role(r.Context(), target)
		if err != nil {
			a.writeError(w, r, err)
			return
		}
		if role == RoleAdmin {
			a.writeJSON(w, r, http.StatusForbidden, errorBody{Error: errCodeForbidden})
			return
		}
	}
	code, err := a.accounts.Admin.IssueSetupCode(r.Context(), localaccount.SetupRequest{
		UserID: account.UserID(req.UserID), Reason: localaccount.SetupReason(req.Reason), Delivery: delivery, RevokeNow: req.RevokeNow,
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	// 码只出现在这一个响应里 (不缓存、不进日志); identifier 是本人设口令时要报的登录名
	a.writeJSON(w, r, http.StatusOK, struct {
		Identifier      string    `json:"identifier"`
		Code            string    `json:"code,omitempty"`
		SentTo          string    `json:"sent_to,omitempty"`
		ExpiresAt       time.Time `json:"expires_at"`
		RevokedSessions int       `json:"revoked_sessions"`
	}{code.Identifier, code.Code, code.To, code.ExpiresAt, code.RevokedSessions})
}

// adminSuspend 封禁: 应用先把自己的状态改掉 (之后 Enabled 为 false, 登录与续期都不行; 最后一个能用的管理员封不掉),
// 再让库踢掉全部会话并推进纪元 (已签出的 access 立即失效)。锁定 (失败次数到了) 与封禁是两回事: 前者在库的计数里、
// 会自己解开。
func (a *App) adminSuspend(w http.ResponseWriter, r *http.Request, _ principal) {
	var req struct {
		UserID string `json:"user_id"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	id := account.UserID(req.UserID)
	if err := a.users.SuspendKeepingAnAdmin(r.Context(), id); err != nil {
		a.writeError(w, r, err)
		return
	}
	n, err := a.accounts.Admin.RevokeSessions(r.Context(), id, "suspended")
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusOK, map[string]int{"revoked_sessions": n})
}

// adminDelete 管理员删人: 与自助注销同一个编排 (库这一侧免近期认证; 管理员的近期认证在 admin 里已经要过)。⛔ 不要直接 DELETE 用户行 —— 库的表没有外键连应用的
// 用户表, 直接删会把口令、会话、待用的码留在库里。
func (a *App) adminDelete(w http.ResponseWriter, r *http.Request, _ principal) {
	var req struct {
		UserID string `json:"user_id"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	if _, err := a.accounts.Admin.DeleteAccount(r.Context(), account.UserID(req.UserID), a.deleteHooks()); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeNoContent(w)
}
