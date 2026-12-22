package localapp

import (
	"net/http"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 接口是 JSON (前端是浏览器里的脚本或手机 App)。三类凭据, 各管一段路径:
//
//   - 没登录: 注册、登录、找回、凭设定码设口令
//   - refresh cookie (HttpOnly、SameSite=Strict, Path 只到 /session/: 别的接口收不到它): 续期、登出、近期认证之后提升会话。
//     手机 App 不用 cookie 时, 把 refresh 存进系统钥匙串, 改成在请求体或头里交 (这个示例只写了 cookie)
//   - access 令牌 (Authorization: Bearer; 前端放在内存里, 不进 cookie、不进 localStorage): 其余接口
//
// 跨站请求伪造: 非安全方法的跨站请求一律拒绝 (http.CrossOriginProtection 按浏览器的 Sec-Fetch-Site / Origin 判断)。
// 登录与注册也要挡: 否则别的站点能让浏览器登进攻击方的账号。
func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register/start", a.registerStart)
	mux.HandleFunc("POST /register/complete", a.registerComplete)
	mux.HandleFunc("POST /signin", a.signIn)
	mux.HandleFunc("POST /signin/action", a.signInAction)
	mux.HandleFunc("POST /recovery/start", a.recoveryStart)
	mux.HandleFunc("POST /recovery/complete", a.recoveryComplete)
	mux.HandleFunc("POST /setup/accept", a.acceptSetup)

	mux.HandleFunc("POST "+refreshCookiePath+"refresh", a.refresh)
	mux.HandleFunc("POST "+refreshCookiePath+"signout", a.signOut)
	mux.HandleFunc("POST "+refreshCookiePath+"elevate", a.elevate)

	mux.Handle("GET /me", a.authed(a.me))
	mux.Handle("POST /stepup/begin", a.authed(a.stepUpBegin))
	mux.Handle("POST /account/email/start", a.authed(a.emailStart))
	mux.Handle("POST /account/email/confirm", a.authed(a.emailConfirm))
	mux.Handle("GET /account/sessions", a.authed(a.listSessions))
	mux.Handle("POST /account/sessions/revoke", a.authed(a.revokeSession))
	mux.Handle("POST /account/delete", a.authed(a.deleteSelf))

	mux.Handle("POST /admin/accounts", a.admin(a.adminCreate))
	mux.Handle("POST /admin/setup-codes", a.admin(a.adminSetupCode))
	mux.Handle("POST /admin/accounts/suspend", a.admin(a.adminSuspend))
	mux.Handle("POST /admin/accounts/delete", a.admin(a.adminDelete))

	return a.cfg.Source.withSource(a.logger, http.NewCrossOriginProtection().Handler(mux))
}

// refresh cookie。
const (
	refreshCookie     = "app_refresh"
	refreshCookiePath = "/session/"
)

func (a *App) setRefreshCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: token, Path: refreshCookiePath, Expires: expires,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode})
}

func (a *App) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "", Path: refreshCookiePath, MaxAge: -1,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode})
}

func refreshTokenOf(r *http.Request) string {
	c, err := r.Cookie(refreshCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// device 会话列表里给本人认出「这是不是我」的信息; 来源是 SourcePolicy 解析过的地址, 不是整条转发链。
func device(r *http.Request) localaccount.Device {
	return localaccount.Device{Description: r.UserAgent(), Source: sourceFromContext(r.Context())}
}

// authedHandler 带着验过的 access 令牌的处理函数。
type authedHandler func(w http.ResponseWriter, r *http.Request, p principal)

// authed 验 access 令牌 (签名、有效期、吊销纪元); 不过 → 401。
func (a *App) authed(h authedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && raw != "" {
			if p, err := a.tokens.verify(r.Context(), raw); err == nil {
				h(w, r, p)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		a.writeJSON(w, r, http.StatusUnauthorized, errorBody{Error: errCodeUnauthorized})
	})
}

// admin 管理面: 管理员角色是应用自己的权限检查 (库的管理面不做); 操作者放进 ctx, 管理面的事件带上它。
//
// 管理面全是写操作, 还要近期认证: 拿到一个管理员的 access 令牌就能给别人发交回型的设定码、踢人、删人。够不够新由库判
// (StepUp.Begin); 不够新时库已开好一条近期认证的流程, 句柄随 reauth_required 交回, 前端交一次口令 (/session/elevate)
// 换了令牌再来。
func (a *App) admin(h authedHandler) http.Handler {
	return a.authed(func(w http.ResponseWriter, r *http.Request, p principal) {
		role, err := a.users.Role(r.Context(), p.Auth.UserID)
		if err != nil {
			a.writeError(w, r, err)
			return
		}
		if role != RoleAdmin {
			a.writeJSON(w, r, http.StatusForbidden, errorBody{Error: errCodeForbidden})
			return
		}
		step, err := a.accounts.StepUp.Begin(r.Context(), localaccount.StepUpRequest{Current: p.Auth})
		if err != nil {
			a.writeError(w, r, err)
			return
		}
		if step.State != localaccount.StepDone {
			code := localaccount.CodeReauthRequired
			a.writeJSON(w, r, localaccount.HTTPStatus(code), errorBody{Error: string(code), Flow: step.Flow, Offered: step.Offered})
			return
		}
		h(w, r.WithContext(localaccount.WithActor(r.Context(), p.Auth.UserID)), p)
	})
}

// stepBody 一步的结果: 走完了就带会话 (refresh 在 cookie 里, access 在这里); 没走完带流程句柄与下一步能做什么。
type stepBody struct {
	State       string                        `json:"state"`
	Flow        string                        `json:"flow,omitempty"`
	Actions     []localaccount.RequiredAction `json:"actions,omitempty"`
	Offered     []localaccount.MethodKind     `json:"offered,omitempty"`
	AccessToken string                        `json:"access_token,omitempty"`
	ExpiresAt   *time.Time                    `json:"expires_at,omitempty"`
	SessionID   string                        `json:"session_id,omitempty"`
}

// finishStep 流程走完 → 存下设备凭据、建会话; 还有待办或还要一种认证 → 交回句柄。
func (a *App) finishStep(w http.ResponseWriter, r *http.Request, step *localaccount.Step) {
	a.storeDevice(w, step.Device)
	if step.State != localaccount.StepDone {
		a.writeJSON(w, r, http.StatusOK, stepBody{State: string(step.State), Flow: step.Flow, Actions: step.Actions, Offered: step.Offered})
		return
	}
	tokens, err := a.accounts.Sessions.Start(r.Context(), localaccount.SessionStart{Auth: *step.Done, Device: device(r)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeSession(w, r, tokens)
}

// writeSession refresh 进 cookie, access 进响应体。
func (a *App) writeSession(w http.ResponseWriter, r *http.Request, t *localaccount.SessionTokens) {
	a.setRefreshCookie(w, t.RefreshToken, t.Session.ExpiresAt)
	expires := t.AccessExpiresAt
	a.writeJSON(w, r, http.StatusOK, stepBody{State: string(localaccount.StepDone), AccessToken: t.AccessToken, ExpiresAt: &expires, SessionID: t.Session.ID})
}

func (a *App) writeNoContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
