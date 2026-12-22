package localapp

import (
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 没登录也能调的: 注册、登录 (含登录后的待办)、找回、凭设定码设口令。对外的回答由库定 (不泄露账号在不在),
// 这里只把它们原样映射成 HTTP。

func (a *App) registerStart(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Email string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	if err := a.accounts.Registration.Start(r.Context(), localaccount.RegistrationStart{Username: req.Username, Email: req.Email}); err != nil {
		a.writeError(w, r, err)
		return
	}
	// 邮箱已被注册时也是这个回答 (库改为通知那个邮箱的主人)
	a.writeJSON(w, r, http.StatusAccepted, struct{}{})
}

func (a *App) registerComplete(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Email, Code, Password, Name string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	reg, err := a.accounts.Registration.Complete(r.Context(), localaccount.Registration{
		Username: req.Username, Email: req.Email, Code: req.Code, Password: req.Password, Name: req.Name,
		AppData: appData{Role: RoleMember}, Device: a.heldDevice(r),
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.finishStep(w, r, reg.Step)
}

func (a *App) signIn(w http.ResponseWriter, r *http.Request) {
	var req struct{ Identifier, Password string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	step, err := a.accounts.SignIn.WithPassword(r.Context(), localaccount.PasswordSignIn{Identifier: req.Identifier, Password: req.Password, Device: a.heldDevice(r)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.finishStep(w, r, step)
}

// signInAction 完成登录后的待办。这个应用只有一种: 第一个管理员首次登录必须改口令 (ActionChangePassword)。
func (a *App) signInAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Flow        string
		NewPassword string `json:"new_password"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	step, err := a.accounts.SignIn.ResolveAction(r.Context(), req.Flow, localaccount.NewPassword(req.NewPassword).WithDevice(a.heldDevice(r)))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.finishStep(w, r, step)
}

func (a *App) recoveryStart(w http.ResponseWriter, r *http.Request) {
	var req struct{ Address string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	if err := a.accounts.Recovery.Start(r.Context(), localaccount.RecoveryStart{Address: req.Address, Device: a.heldDevice(r)}); err != nil {
		// 只有与账号无关的几种: 没配发信、被限
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, r, http.StatusAccepted, struct{}{})
}

// recoveryComplete 凭 6 位码 (address + code), 或凭信里链接带着的随机串 (token)。
func (a *App) recoveryComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address, Code string
		Token         string
		NewPassword   string `json:"new_password"`
	}
	if !a.decodeJSON(w, r, &req) {
		return
	}
	step, err := a.accounts.Recovery.Complete(r.Context(), localaccount.RecoveryCompletion{
		Address: req.Address, Code: req.Code, Link: localaccount.RecoveryLinkToken(req.Token), NewPassword: req.NewPassword, Device: a.heldDevice(r),
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.finishStep(w, r, step)
}

// acceptSetup 凭设定码设口令 (邀请、管理员发起的重置): 本人报登录名 + 码 + 自己定的新口令。
func (a *App) acceptSetup(w http.ResponseWriter, r *http.Request) {
	var req struct{ Identifier, Code, Password string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	step, err := a.accounts.Registration.AcceptSetup(r.Context(), localaccount.SetupAcceptance{Identifier: req.Identifier, Code: req.Code, Password: req.Password, Device: a.heldDevice(r)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.finishStep(w, r, step)
}

// refresh 续期: 交 refresh cookie, 得到新的一对令牌 (refresh 每次轮换; 拿已经换掉的旧 refresh 来 = 重放,
// 库吊销这个人的全部会话)。
func (a *App) refresh(w http.ResponseWriter, r *http.Request) {
	tokens, err := a.accounts.Sessions.Refresh(r.Context(), localaccount.SessionRefresh{RefreshToken: refreshTokenOf(r), Device: device(r)})
	if err != nil {
		if localaccount.CodeOf(err) == localaccount.CodeInvalidCredentials {
			// 这里没开重用宽限, 被拒就是这条会话没了, 直接删没有损失。开了宽限的不能照抄: 几个标签页共用 cookie 时, 一个标签页
			// 刚提升完, 另一个拿提升之前的那张来续只是被拒, 会话还在 —— 这里一删, 删掉的是提升刚换上的那张。提升与续期要排队做,
			// 或让页面带着此刻的 cookie 再续一次, 还是不行才删
			a.clearRefreshCookie(w)
		}
		a.writeError(w, r, err)
		return
	}
	a.writeSession(w, r, tokens)
}

func (a *App) signOut(w http.ResponseWriter, r *http.Request) {
	if err := a.accounts.Sessions.End(r.Context(), refreshTokenOf(r)); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.clearRefreshCookie(w)
	a.writeNoContent(w)
}

// elevate 近期认证的第二步: 交口令 → 认证结果更新进这条会话, 换一对新令牌 (再认证之后换新令牌)。
// 流程句柄来自 /stepup/begin (那一步要 access 令牌); 句柄绑定了是谁, refresh cookie 指明是哪条会话, 库核对两者是同一个人。
func (a *App) elevate(w http.ResponseWriter, r *http.Request) {
	var req struct{ Flow, Password string }
	if !a.decodeJSON(w, r, &req) {
		return
	}
	step, err := a.accounts.StepUp.WithPassword(r.Context(), localaccount.PasswordStepUp{Flow: req.Flow, Password: req.Password, Device: a.heldDevice(r)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if step.State != localaccount.StepDone {
		a.writeJSON(w, r, http.StatusOK, stepBody{State: string(step.State), Flow: step.Flow, Offered: step.Offered})
		return
	}
	tokens, err := a.accounts.Sessions.Elevate(r.Context(), localaccount.SessionElevate{RefreshToken: refreshTokenOf(r), Auth: *step.Done})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeSession(w, r, tokens)
}
