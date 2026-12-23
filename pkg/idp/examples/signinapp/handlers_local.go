package signinapp

import (
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 本地注册入口 (localaccount) 的页面: 口令登录、注册、找回。库只给门面, 表单与提示是应用的。

func (a *App) passwordSignIn(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	step, err := a.accounts.SignIn.WithPassword(r.Context(), localaccount.PasswordSignIn{
		Identifier: r.PostFormValue("identifier"), Password: r.PostFormValue("password"), Device: a.heldDevice(r),
	})
	if err != nil {
		a.localFailed(w, r, "登录没有成功", err)
		return
	}
	a.finishLocalStep(w, r, step, next)
}

func (a *App) registerForm(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, registerPage, nil)
}

// registerStart 发验证码。邮箱已被别的本地账号验证过时库照样回成功 (改为通知那个邮箱的主人), 页面不透露这一点。
// 只有第三方账号用着这个邮箱时, 照常发验证码: 本地账号与第三方账号可以同邮箱。
func (a *App) registerStart(w http.ResponseWriter, r *http.Request) {
	username, email := r.PostFormValue("username"), r.PostFormValue("email")
	if err := a.accounts.Registration.Start(r.Context(), localaccount.RegistrationStart{Username: username, Email: email}); err != nil {
		a.localFailed(w, r, "注册没有成功", err)
		return
	}
	a.render(w, r, http.StatusOK, registerCodePage, map[string]string{"Username": username, "Email": email})
}

func (a *App) registerComplete(w http.ResponseWriter, r *http.Request) {
	done, err := a.accounts.Registration.Complete(r.Context(), localaccount.Registration{
		Username: r.PostFormValue("username"), Email: r.PostFormValue("email"),
		Code: r.PostFormValue("code"), Password: r.PostFormValue("password"), Device: a.heldDevice(r),
	})
	if err != nil {
		a.localFailed(w, r, "注册没有成功", err)
		return
	}
	a.finishLocalStep(w, r, done.Step, "")
}

func (a *App) recoveryForm(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, recoveryPage, nil)
}

// recoveryStart 对外永远成功: 地址不是任何本地账号验证过的邮箱 (包括只有第三方账号用着它)、或那个账号没有口令时什么都不发。
func (a *App) recoveryStart(w http.ResponseWriter, r *http.Request) {
	address := r.PostFormValue("address")
	if err := a.accounts.Recovery.Start(r.Context(), localaccount.RecoveryStart{Address: address, Device: a.heldDevice(r)}); err != nil {
		a.localFailed(w, r, "找回没有成功", err)
		return
	}
	a.render(w, r, http.StatusOK, recoveryCodePage, map[string]string{"Address": address})
}

func (a *App) recoveryComplete(w http.ResponseWriter, r *http.Request) {
	step, err := a.accounts.Recovery.Complete(r.Context(), localaccount.RecoveryCompletion{
		Address: r.PostFormValue("address"), Code: r.PostFormValue("code"), NewPassword: r.PostFormValue("new_password"),
		Device: a.heldDevice(r),
	})
	if err != nil {
		a.localFailed(w, r, "找回没有成功", err)
		return
	}
	a.finishLocalStep(w, r, step, "")
}

// finishLocalStep 流程走完 → 存下设备凭据、建会话、记登录、回到 next。会话由应用自己管, 所以拿到结果先建会话, 中间不隔别的步骤:
// 库在交出结果之前比对过一次口令, 之后到会话写进去之间口令换掉的拦不住。登录后的待办 (首次登录改口令之类) 这个示例不处理:
// 策略里没开要待办的项, 走不到这里; 开了的应用在这里接着画待办的页面 (见 examples/localapp)。
func (a *App) finishLocalStep(w http.ResponseWriter, r *http.Request, step *localaccount.Step, next string) {
	if step.State != localaccount.StepDone || step.Done == nil {
		a.renderMessage(w, r, http.StatusConflict, message{Title: "还有一步", Detail: "这个示例不处理登录后的待办。"})
		return
	}
	a.storeDevice(w, step.Device)
	auth := *step.Done
	a.sessions.start(w, r, appSession{UserID: auth.UserID, Kind: KindLocal, At: auth.At, Proof: auth})
	if err := a.users.LogSignIn(r.Context(), auth.UserID, KindLocal, auth.At); err != nil {
		// 人已经登录了, 少一条记录不挡
		a.logger.ErrorContext(r.Context(), "登录记录没有写进去", "err", err)
	}
	redirectNext(w, r, next)
}

// localFailed 本地注册入口的错误: 按错误码 (不比对文字) 选状态与说明; 存储故障之类的原因进日志, 页面不带。
func (a *App) localFailed(w http.ResponseWriter, r *http.Request, title string, err error) {
	code := localaccount.CodeOf(err)
	status := localaccount.HTTPStatus(code)
	if status >= http.StatusInternalServerError {
		a.logger.ErrorContext(r.Context(), "本地注册入口出错", "code", string(code), "err", err)
	}
	detail := localDetail[code]
	if detail == "" {
		detail = "请稍后再试。"
	}
	a.renderMessage(w, r, status, message{Title: title, Detail: detail + " (" + string(code) + ")", LinkURL: "/login", LinkText: "回到登录"})
}

// localDetail 错误码 → 给用户看的说明。
var localDetail = map[localaccount.Code]string{
	localaccount.CodeInvalidCredentials: "用户名、邮箱或口令不对。",
	localaccount.CodeThrottled:          "试得太多了, 过一会儿再试。",
	localaccount.CodeAccountDisabled:    "这个账号不能用了。",
	localaccount.CodeInvalidCode:        "验证码或链接不对, 或已过期。",
	localaccount.CodePasswordRejected:   "这个口令不能用, 换一个。",
	localaccount.CodeUsernameTaken:      "用户名已被占用。",
	localaccount.CodeReauthRequired:     "登录太久之前了, 请重新登录。",
}
