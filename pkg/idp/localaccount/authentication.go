package localaccount

import (
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// MethodKind 认证方式 (字符串值稳定)。
type MethodKind string

const (
	MethodPassword     MethodKind = "password"
	MethodEmailCode    MethodKind = "email_code"
	MethodTOTP         MethodKind = "totp"          // 第二阶段
	MethodRecoveryCode MethodKind = "recovery_code" // 第二阶段
	MethodPasskey      MethodKind = "passkey"       // 第二阶段
)

// AllMethodKinds 全部认证方式。
func AllMethodKinds() []MethodKind {
	return []MethodKind{MethodPassword, MethodEmailCode, MethodTOTP, MethodRecoveryCode, MethodPasskey}
}

// AssuranceLevel 保证等级 (借 NIST 的 AAL, 只用到两级)。零值 = 没有认证。
type AssuranceLevel int

const (
	// AssuranceNone 没有认证
	AssuranceNone AssuranceLevel = 0
	// AssuranceAAL1 任何一种方式
	AssuranceAAL1 AssuranceLevel = 1
	// AssuranceAAL2 两种不同类别的因素, 或一种单独就到二级的方式 (带用户验证的 passkey)
	AssuranceAAL2 AssuranceLevel = 2
)

// Authentication 认证结果: 流程走完得到; 应用放进自己的会话, 敏感操作时原样交回来当「凭证」。
type Authentication struct {
	UserID account.UserID
	// At 最近一次认证的时刻 (OIDC 令牌的 auth_time)
	At time.Time
	// Methods 用了哪些方式 (库自己的枚举, 比 AMR 细: 恢复码、邮箱验证码在 RFC 8176 里没有对应值)
	Methods []MethodKind
	// AMR RFC 8176 的值 (给 OIDC 令牌)
	AMR   []string
	Level AssuranceLevel
	// passwordMark 登录走完那一刻存着的口令的指纹; nil = 不比对 (近期认证、没配口令、应用自己拼的或存取过一遍的)。
	// 建会话时用它再比对一次 (见 SessionService.Start)
	passwordMark *string
}

// StepState 流程的一步走到了哪里 (字符串值稳定)。
type StepState string

const (
	// StepNeedFactor 还要做一种认证 (Step.Offered 是这一步可以用的方式)
	StepNeedFactor StepState = "need_factor"
	// StepNeedAction 认证已通过, 还有待办 (Step.Actions)
	StepNeedAction StepState = "need_action"
	// StepDone 走完了 (Step.Done 是认证结果)
	StepDone StepState = "done"
)

// RequiredAction 待办。库自己的几种之外, 应用可以经 Hooks.RequiredActions 加自定义的 (如 "accept_terms"),
// 自己完成之后调 ResolveAction。
type RequiredAction string

const (
	// ActionChangePassword 必须改口令 (管理员发的初始口令、有证据表明口令已泄露)
	ActionChangePassword RequiredAction = "change_password"
	// ActionVerifyEmail 必须验证邮箱 (Policy.RequireVerifiedEmail)
	ActionVerifyEmail RequiredAction = "verify_email"
	// ActionEnableSecondFactor 必须开第二因素 (第二阶段)
	ActionEnableSecondFactor RequiredAction = "enable_second_factor"
)

// PasswordAdvice 新口令命中泄露库、但按策略放行时的提示。
type PasswordAdvice struct {
	Breached bool
	// BreachCount 出现次数 (提示的说服力几乎全在这个数字上)
	BreachCount int
	// Checked 是否真的查过。false 时 (没启用或查不了) 不能把「没有警告」显示成「口令安全」
	Checked bool
}

// Step 流程的一步: 所有 SignIn.* 与 StepUp.* 都返回它。
type Step struct {
	// Flow 流程句柄 (短期有效、只能用一次; 每一步换一个); State 为 StepDone 时为空
	Flow  string
	State StepState
	// Offered StepNeedFactor 时这一步可以用哪些方式。只在第一因素通过之后才按账号给, 之前不透露账号开了什么
	Offered []MethodKind
	// Actions StepNeedAction 时还要先做完什么
	Actions []RequiredAction
	// Done StepDone 时的认证结果
	Done *Authentication
	// Advice 这一步设了新口令时 (注册、找回、凭设定码) 泄露检查的结论: Breached 时提示用户换一个 (策略是警告放行);
	// Checked 为 false 时 (没启用或查不了) 不能把「没有警告」显示成「口令安全」。没设新口令的步骤为 nil
	Advice *PasswordAdvice
	// Device 登录 (含注册、找回、凭设定码设口令之后的) 走完时: 这台设备该存的新的整段凭据, 应用照存、盖掉原来的
	// (见 DeviceCredentials)。没给 Keys.Devices、还有待办、近期认证时为空: 不要动设备上原来存着的
	Device DeviceCredentials
}

// SignInMethod 一个账号的一种登录方式 (给「登录方式」页与管理面)。
type SignInMethod struct {
	Kind MethodKind
	// ID passkey 的凭据编号 (给页面当键); 口令与 TOTP 为空
	ID string
	// Label passkey 的名字
	Label                 string
	CreatedAt, LastUsedAt time.Time
	// Removable 去掉它之后还有没有别的登录方式
	Removable bool
}
