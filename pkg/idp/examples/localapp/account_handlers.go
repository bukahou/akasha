package localapp

import (
	"context"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 凭 access 令牌的: 自己的资料、近期认证的第一步、改邮箱、会话、注销。敏感操作把令牌里的认证信息原样交给库当凭证;
// 不够新 (默认 10 分钟) 时库回 reauth_required, 前端走一遍 /stepup/begin → /session/elevate 再来。

func (a *App) me(w http.ResponseWriter, r *http.Request, p principal) {
	user, err := a.users.GetUserByID(r.Context(), p.Auth.UserID)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if user == nil {
		a.writeJSON(w, r, http.StatusNotFound, errorBody{Error: string(localaccount.CodeUserNotFound)})
		return
	}
	role, err := a.users.Role(r.Context(), p.Auth.UserID)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusOK, map[string]any{
		"user_id": user.ID, "username": user.Username, "email": user.Email, "email_verified": user.EmailVerified, "role": role,
		"authenticated_at": p.Auth.At, "methods": p.Auth.Methods,
	})
}

// stepUpBegin 近期认证的第一步: 已经够新 → done; 否则交回句柄与可用的方式 (这个应用只给口令)。
func (a *App) stepUpBegin(w http.ResponseWriter, r *http.Request, p principal) {
	step, err := a.accounts.StepUp.Begin(r.Context(), localaccount.StepUpRequest{Current: p.Auth})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusOK, stepBody{State: string(step.State), Flow: step.Flow, Offered: step.Offered})
}

// emailStart 改邮箱的第一步 (要近期认证): 码发到新地址。新地址已属别人也照常回 202 (到确认那一步才报)。
func (a *App) emailStart(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		NewAddress string `json:"new_address"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	if err := a.accounts.Identifiers.StartEmailChange(r.Context(), p.Auth, req.NewAddress); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusAccepted, struct{}{})
}

// emailConfirm 改邮箱的第二步: 交码 → 写入新地址 (已验证), 踢掉其它会话、推进吊销纪元、通知旧地址。
// 当前这台设备留下: 按库给的 ReissueAt 重签一张 access (原来那张已被纪元判失效)。
func (a *App) emailConfirm(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct{ Code string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	changed, err := a.accounts.Identifiers.ConfirmEmailChange(r.Context(), localaccount.EmailChangeConfirm{
		UserID: p.Auth.UserID, Code: req.Code, KeepSession: p.SessionID,
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	token, expires, err := a.tokens.reissue(r.Context(), p, changed.ReissueAt)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusOK, stepBody{State: string(localaccount.StepDone), AccessToken: token, ExpiresAt: &expires, SessionID: p.SessionID})
}

type sessionView struct {
	SessionID    string    `json:"session_id"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	Device       string    `json:"device"`
	Source       string    `json:"source"`
	Current      bool      `json:"current"`
}

func (a *App) listSessions(w http.ResponseWriter, r *http.Request, p principal) {
	list, err := a.accounts.Sessions.List(r.Context(), p.Auth.UserID)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := make([]sessionView, 0, len(list))
	for _, s := range list {
		out = append(out, sessionView{SessionID: s.ID, CreatedAt: s.CreatedAt, LastActiveAt: s.LastActiveAt,
			Device: s.Device.Description, Source: s.Device.Source, Current: s.ID == p.SessionID})
	}
	a.writeJSON(w, r, http.StatusOK, out)
}

// revokeSession 踢掉自己的一台设备 (不是自己的会话编号: 什么都不做)。被踢的设备手上的 access 在有效期内仍然有效。
func (a *App) revokeSession(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		SessionID string `json:"session_id"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	if err := a.accounts.Sessions.Revoke(r.Context(), p.Auth.UserID, req.SessionID); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeNoContent(w)
}

// deleteSelf 自助注销 (要近期认证): 走库的注销编排 —— 停用 → 清库里的口令、会话、码并推进纪元 → 删用户行 → 应用删业务数据。
// 页面上应当再要一次明确的确认。
func (a *App) deleteSelf(w http.ResponseWriter, r *http.Request, p principal) {
	if _, err := a.accounts.Deletion.Delete(r.Context(), p.Auth, a.deleteHooks()); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.clearRefreshCookie(w)
	a.writeNoContent(w)
}

// deleteHooks 注销前后应用要做的事: 至少留一个管理员 (否决时什么都没动); 删业务数据 (这个应用没有别的表)。
func (a *App) deleteHooks() localaccount.DeleteHooks {
	return localaccount.DeleteHooks{
		Before: func(ctx context.Context, userID account.UserID) error {
			role, err := a.users.Role(ctx, userID)
			if err != nil || role != RoleAdmin {
				return err
			}
			n, err := a.users.CountAdmins(ctx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return errLastAdmin
			}
			return nil
		},
	}
}
