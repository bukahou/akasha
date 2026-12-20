package localaccount

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/breach"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// Policy 可换的策略。字段的零值 = 默认值 (DefaultPolicy 给出全部默认值); 布尔开关都取「零值 = 安全或默认的一边」。
// 不可换的规则 (口令校验只有一个调用点、凭据相关失败对外同一个码、计数键是原文且维度互相独立、
// 码只存 HMAC 且一次性、不按邮箱认亲、最后一种登录方式不能去掉……) 不在这里, 也没有开关。
type Policy struct {
	// Identifiers 允许哪些标识登录。nil = 只用用户名。
	Identifiers []IdentifierKind
	// UsernameRequired 建号时用户名必填。只用用户名登录时它必须为 true。
	UsernameRequired bool
	// Username 用户名的规则。
	Username UsernamePolicy
	// Registration 注册方式。零值 = 关闭。
	Registration RegistrationMode
	// RequireVerifiedEmail 登录后邮箱还没验证过的, 得到 ActionVerifyEmail 这项待办。
	RequireVerifiedEmail bool
	// NoPasswordOnUpstreamAccounts 只有上游身份的账号不许加口令 (默认允许: 先近期认证, 再 Password.Set)。
	NoPasswordOnUpstreamAccounts bool

	Password  PasswordPolicy
	Login     LoginPolicy
	Send      SendPolicy
	Codes     CodePolicy
	Flows     FlowPolicy
	Sessions  SessionPolicy
	Challenge ChallengePolicy
	Notify    NotifyPolicy

	// ReauthWindow 近期认证的窗口: 敏感操作交来的认证结果要在这么久之内。0 = 10 分钟。
	ReauthWindow time.Duration
	// SecondFactor 第二因素的策略 (第二阶段)。零值 = 用户自己决定开不开。
	SecondFactor SecondFactorMode
	// SendTimeout 异步投递一封信的超时。0 = 30 秒。
	SendTimeout time.Duration
}

// UsernamePolicy 用户名的规则: 先按 PRECIS UsernameCaseMapped (RFC 8265) 规范化 (全半角统一、大小写折叠),
// 再按长度与字符集检查。默认只许 [a-z0-9_.-], 易混字符进不来。
type UsernamePolicy struct {
	// MinLength、MaxLength 按规范化之后的字符数。0 = 3、32。
	MinLength int
	MaxLength int
	// AllowUnicode 允许字母数字以外的 Unicode 字符 (仍按 PRECIS 规范化)。默认不许。
	AllowUnicode bool
}

// RegistrationMode 注册方式。
type RegistrationMode string

const (
	// RegistrationClosed 关闭 (零值): 除了启动时建第一个管理员 (Admin.Bootstrap), 不经本模块新建任何账号
	RegistrationClosed RegistrationMode = ""
	// RegistrationAdminOnly 只能由管理员建号: 建号后发设定码, 本人凭码设口令
	RegistrationAdminOnly RegistrationMode = "admin_only"
	// RegistrationInviteOnly 只能凭邀请: 管理员发起邀请 (建号并发设定码, 原因记为邀请), 本人凭码完成
	RegistrationInviteOnly RegistrationMode = "invite_only"
	// RegistrationOpen 开放: 谁都能自助注册 (仍过 Admission), 管理员建号与邀请照样可用
	RegistrationOpen RegistrationMode = "open"
)

// PasswordPolicy 口令的策略。没有组成规则、不定期强制改, 也不提供这两个开关。
type PasswordPolicy struct {
	// MinLength、MaxLength 按规范化之后的字符数 (码点数)。0 = 8、128。MinLength 不得低于 8。
	// 只用口令、没有第二因素时建议 15 (PasswordOnlyPolicy)。
	MinLength int
	MaxLength int
	// AllowCommonPasswords 不比对内置的常用口令表 (默认比对, 命中即拒绝)。
	AllowCommonPasswords bool
	// Breach 泄露口令检查 (HIBP、本地词表; 见 NewPwnedBreachChecker 等)。nil = 不查 (启动日志写明)。
	Breach BreachChecker
	// RejectBreached 命中泄露库时拒绝 (默认警告放行, 提示进 Step.Advice)。
	RejectBreached bool
	// Argon2Memory (KiB)、Argon2Time、Argon2Threads 新哈希的参数。0 = 19 MiB、2、1。
	Argon2Memory  uint32
	Argon2Time    uint32
	Argon2Threads uint8
	// LegacyBcryptCost 存量 bcrypt 哈希补齐到的 cost (每次校验的工作量相同, 不让耗时标出没升级的老账号)。
	// 0 = 10; 确定没有 bcrypt 存量时设 -1 (不补齐, 省一次 bcrypt)。
	LegacyBcryptCost int
	// HashConcurrency 同时进行的口令哈希数。0 = GOMAXPROCS。
	HashConcurrency int
	// HashQueueTimeout 排队的上限, 超过回「被限」。0 = 5 秒。
	HashQueueTimeout time.Duration
}

// BreachChecker 泄露口令检查: 只负责查, 放行与否由策略决定。传进来的是明文, 实现不得记录或原样外发。
type BreachChecker = breach.Checker

// BreachResult、BreachVerdict 一次检查的结论; 没查成 (Unknown) 占零值位。
type (
	BreachResult  = breach.Result
	BreachVerdict = breach.Verdict
)

const (
	BreachUnknown = breach.Unknown
	BreachClean   = breach.Clean
	BreachFound   = breach.Found
	BreachSkipped = breach.Skipped
)

// NewPwnedBreachChecker 查 Have I Been Pwned 的 Range 接口 (k-anonymity: 只发 SHA-1 的前 5 位)。默认超时 2 秒。
func NewPwnedBreachChecker(opts ...PwnedOption) BreachChecker { return breach.Pwned(opts...) }

// PwnedOption 配置在线检查。
type PwnedOption = breach.PwnedOption

// WithPwnedHTTPClient、WithPwnedBaseURL 换 http.Client、换上游地址 (测试或走代理时)。
var (
	WithPwnedHTTPClient = breach.WithPwnedHTTPClient
	WithPwnedBaseURL    = breach.WithPwnedBaseURL
)

// NewLocalBreachList 从文件装载离线泄露口令集 (每行一个 SHA-1, 可带 :次数)。装不上或一条有效条目都没有时
// 返回错误 (配了却装不上是部署错误)。
func NewLocalBreachList(path string) (BreachChecker, error) { return breach.LocalFile(path) }

// LoginPolicy 登录失败计数。阈值 10、封顶 20、每 5 分钟衰减 1 (最坏锁 55 分钟)。
type LoginPolicy struct {
	// Threshold、Ceiling、DecayInterval 0 = 10、20、5 分钟。
	Threshold     int
	Ceiling       int
	DecayInterval time.Duration
	// SourceDimension 按来源计数。来源认不准、所有人来源相同时 (所有请求经同一个转发), 它会把全站一起锁住:
	// 这时关掉。默认开。
	SourceDimension SourceDimensionMode
	// LockoutBlocksCorrectPassword 账号维度处于退避中时口令对了也拒绝 (挡在线猜测; 代价是任何人都能把别人的账号
	// 暂时锁住)。默认不拒绝: 口令对的人不受账号维度约束。
	LockoutBlocksCorrectPassword bool
}

// SourceDimensionMode 来源维度开不开。
type SourceDimensionMode string

const (
	SourceDimensionOn  SourceDimensionMode = "" // 零值
	SourceDimensionOff SourceDimensionMode = "off"
)

// SendPolicy 发码限量。每一维的窗口零值 = 默认; Limit 为负 = 这一维不生效。
type SendPolicy struct {
	// PerAddress 同一 (用途, 地址): 默认 10 分钟 3 次且间隔 60 秒
	PerAddress SendWindow
	// PerAddressDaily 同一地址所有用途合计: 默认每天 10 次
	PerAddressDaily SendWindow
	// PerSource 同一来源: 默认每小时 20 次
	PerSource SendWindow
	// Global 全站合计: 默认每小时 1000 次
	Global SendWindow
}

// SendWindow 固定窗口的限量。
type SendWindow struct {
	Limit    int
	Window   time.Duration
	Cooldown time.Duration
}

// CodePolicy 码。
type CodePolicy struct {
	// TTL、MaxAttempts 6 位验证码: 0 = 10 分钟、5 次。
	TTL         time.Duration
	MaxAttempts int
	// FailureLimit、FailureWindow 同一 (用途, 主体) 的失败跨重发累计到这么多次 (从第一次失败起的窗口内),
	// 码一律无效直到窗口过去或成功一次。0 = 10 次、24 小时。
	FailureLimit  int
	FailureWindow time.Duration
	// SetupTTL、SetupMaxAttempts 设定码: 0 = 24 小时、5 次。
	SetupTTL         time.Duration
	SetupMaxAttempts int
}

// FlowPolicy 流程。
type FlowPolicy struct {
	// TTL 一条流程从建立起的有效期。0 = 10 分钟。
	TTL time.Duration
	// MaxFailures 一条流程上允许的失败次数。0 = 5。
	MaxFailures int
}

// SessionPolicy 库管的会话。
type SessionPolicy struct {
	// RefreshTTL refresh 的滚动有效期。0 = 30 天。
	RefreshTTL time.Duration
	// MaxLifetime 一条会话从建立起的总时长上限。0 = 90 天。
	MaxLifetime time.Duration
	// IdleTimeout 闲置上限; 0 = 不设。
	IdleTimeout time.Duration
	// RefreshReuseGrace 刚被轮换掉的旧 refresh 在这段时间内再来, 不算重放 (按同一会话再发一次)。
	// 0 = 不给宽限 (默认); 开也建议不超过 30 秒: 宽限期内偷到旧令牌的一方能和合法客户端分叉而不被发现。
	RefreshReuseGrace time.Duration
}

// ChallengePolicy 人机验证 (配了 ChallengeVerifier 时)。默认: 注册、发码、找回都要; 登录只在来源维度的计数
// 过半之后要。
type ChallengePolicy struct {
	SkipRegister bool
	SkipSendCode bool
	SkipRecover  bool
	SignIn       ChallengeSignInMode
	// RejectWhenUnavailable 人机验证服务不可用时拒绝 (默认放行并发降级事件)。
	RejectWhenUnavailable bool
}

// ChallengeSignInMode 登录什么时候要人机验证。
type ChallengeSignInMode string

const (
	ChallengeSignInAfterSourceHalf ChallengeSignInMode = "" // 零值: 来源维度计数过半之后
	ChallengeSignInAlways          ChallengeSignInMode = "always"
	ChallengeSignInNever           ChallengeSignInMode = "never"
)

// NotifyPolicy 通知 (账号有可通知的地址、配了发信时发)。默认全发; Off 里列出不发的种类。
// 找回完成、邮箱改了 (发旧地址)、绑定了上游身份, 以及第二阶段「加」一种登录方式的通知不可关。
type NotifyPolicy struct {
	Off []messages.Notice
}

// mandatoryNotices 不可关的通知。
var mandatoryNotices = []messages.Notice{
	messages.NoticeRecoveryCompleted, messages.NoticeEmailChanged, messages.NoticeIdentityLinked,
	messages.NoticeSecondFactorEnabled, messages.NoticePasskeyAdded,
}

// NoticeMandatory 这种通知能不能关。
func NoticeMandatory(n messages.Notice) bool { return slices.Contains(mandatoryNotices, n) }

// SecondFactorMode 第二因素的策略 (第二阶段)。
type SecondFactorMode string

const (
	SecondFactorOptional SecondFactorMode = ""         // 零值: 用户自己决定开不开
	SecondFactorOff      SecondFactorMode = "off"      // 不提供
	SecondFactorRequired SecondFactorMode = "required" // 必须开 (没开的登录后得到 ActionEnableSecondFactor)
)

// DefaultPolicy 全部默认值 (出处见各字段)。
func DefaultPolicy() Policy {
	p, err := Policy{}.resolve()
	if err != nil {
		panic("localaccount: 默认策略不合法: " + err.Error()) // 默认值是写死的, 走到这里是库的缺陷
	}
	return p
}

// PasswordOnlyPolicy 只用口令 (没有第二因素) 的预设: 口令最短 15 (NIST 对单因素口令的要求), 其余同默认。
func PasswordOnlyPolicy() Policy {
	p := DefaultPolicy()
	p.Password.MinLength = 15
	return p
}

// minPasswordLength 口令最短长度的下限 (OWASP ASVS 一级)。
const minPasswordLength = 8

var errPolicy = errors.New("策略不合法")

func policyErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errPolicy}, args...)...)
}

// resolve 填上默认值并检查。
func (p Policy) resolve() (Policy, error) {
	if p.Identifiers == nil {
		p.Identifiers = []IdentifierKind{IdentifierUsername}
		p.UsernameRequired = true
	}
	for _, k := range p.Identifiers {
		if k != IdentifierUsername && k != IdentifierEmail {
			return p, policyErr("不认识的标识种类 %q", k)
		}
	}
	if len(p.Identifiers) == 0 {
		return p, policyErr("至少允许一种标识登录")
	}
	if slices.Equal(p.Identifiers, []IdentifierKind{IdentifierUsername}) && !p.UsernameRequired {
		return p, policyErr("只用用户名登录时用户名必须必填, 否则建出来的账号登录不了")
	}
	switch p.Registration {
	case RegistrationClosed, RegistrationOpen, RegistrationInviteOnly, RegistrationAdminOnly:
	default:
		return p, policyErr("不认识的注册方式 %q", p.Registration)
	}
	switch p.SecondFactor {
	case SecondFactorOptional, SecondFactorOff, SecondFactorRequired:
	default:
		return p, policyErr("不认识的第二因素策略 %q", p.SecondFactor)
	}

	u := &p.Username
	u.MinLength = orInt(u.MinLength, 3)
	u.MaxLength = orInt(u.MaxLength, 32)
	if u.MinLength < 1 || u.MaxLength < u.MinLength || u.MaxLength > 128 {
		return p, policyErr("用户名长度 %d–%d 不合法", u.MinLength, u.MaxLength)
	}

	pw := &p.Password
	pw.MinLength = orInt(pw.MinLength, minPasswordLength)
	pw.MaxLength = orInt(pw.MaxLength, 128)
	if pw.MinLength < minPasswordLength {
		return p, policyErr("口令最短长度不得低于 %d", minPasswordLength)
	}
	if pw.MaxLength < pw.MinLength || pw.MaxLength > 1024 {
		return p, policyErr("口令最长长度 %d 不合法", pw.MaxLength)
	}
	if pw.Breach == nil {
		pw.Breach = breach.Noop()
	}
	if pw.Argon2Memory == 0 {
		pw.Argon2Memory = 19 * 1024
	}
	if pw.Argon2Time == 0 {
		pw.Argon2Time = 2
	}
	if pw.Argon2Threads == 0 {
		pw.Argon2Threads = 1
	}
	pw.LegacyBcryptCost = orInt(pw.LegacyBcryptCost, 10)
	pw.HashConcurrency = orInt(pw.HashConcurrency, runtime.GOMAXPROCS(0))
	pw.HashQueueTimeout = orDur(pw.HashQueueTimeout, 5*time.Second)

	l := &p.Login
	l.Threshold = orInt(l.Threshold, 10)
	l.Ceiling = orInt(l.Ceiling, 20)
	l.DecayInterval = orDur(l.DecayInterval, 5*time.Minute)
	if l.SourceDimension != SourceDimensionOn && l.SourceDimension != SourceDimensionOff {
		return p, policyErr("不认识的来源维度设置 %q", l.SourceDimension)
	}

	s := &p.Send
	s.PerAddress = orWindow(s.PerAddress, SendWindow{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second})
	s.PerAddressDaily = orWindow(s.PerAddressDaily, SendWindow{Limit: 10, Window: 24 * time.Hour})
	s.PerSource = orWindow(s.PerSource, SendWindow{Limit: 20, Window: time.Hour})
	s.Global = orWindow(s.Global, SendWindow{Limit: 1000, Window: time.Hour})

	c := &p.Codes
	c.TTL = orDur(c.TTL, 10*time.Minute)
	c.MaxAttempts = orInt(c.MaxAttempts, 5)
	c.FailureLimit = orInt(c.FailureLimit, 10)
	c.FailureWindow = orDur(c.FailureWindow, 24*time.Hour)
	c.SetupTTL = orDur(c.SetupTTL, 24*time.Hour)
	c.SetupMaxAttempts = orInt(c.SetupMaxAttempts, 5)

	f := &p.Flows
	f.TTL = orDur(f.TTL, 10*time.Minute)
	f.MaxFailures = orInt(f.MaxFailures, 5)

	ss := &p.Sessions
	ss.RefreshTTL = orDur(ss.RefreshTTL, 30*24*time.Hour)
	ss.MaxLifetime = orDur(ss.MaxLifetime, 90*24*time.Hour)
	if ss.MaxLifetime < ss.RefreshTTL {
		return p, policyErr("会话总时长上限不得短于 refresh 的有效期")
	}

	switch p.Challenge.SignIn {
	case ChallengeSignInAfterSourceHalf, ChallengeSignInAlways, ChallengeSignInNever:
	default:
		return p, policyErr("不认识的登录人机验证设置 %q", p.Challenge.SignIn)
	}
	for _, n := range p.Notify.Off {
		if !slices.Contains(messages.AllNotices(), n) {
			return p, policyErr("不认识的通知种类 %q", n)
		}
		if NoticeMandatory(n) {
			return p, policyErr("通知 %q 不可关", n)
		}
	}

	p.ReauthWindow = orDur(p.ReauthWindow, 10*time.Minute)
	p.SendTimeout = orDur(p.SendTimeout, 30*time.Second)

	for name, d := range map[string]time.Duration{
		"Login.DecayInterval": l.DecayInterval, "Codes.TTL": c.TTL, "Codes.FailureWindow": c.FailureWindow,
		"Codes.SetupTTL": c.SetupTTL, "Flows.TTL": f.TTL, "Sessions.RefreshTTL": ss.RefreshTTL,
		"ReauthWindow": p.ReauthWindow, "SendTimeout": p.SendTimeout, "Password.HashQueueTimeout": pw.HashQueueTimeout,
	} {
		if d <= 0 {
			return p, policyErr("%s 必须为正", name)
		}
	}
	if ss.IdleTimeout < 0 || ss.RefreshReuseGrace < 0 {
		return p, policyErr("会话的闲置上限与重用宽限期不得为负")
	}
	for name, n := range map[string]int{
		"Login.Threshold": l.Threshold, "Codes.MaxAttempts": c.MaxAttempts, "Codes.FailureLimit": c.FailureLimit,
		"Codes.SetupMaxAttempts": c.SetupMaxAttempts, "Flows.MaxFailures": f.MaxFailures,
		"Password.HashConcurrency": pw.HashConcurrency,
	} {
		if n <= 0 {
			return p, policyErr("%s 必须为正", name)
		}
	}
	return p, nil
}

func orInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func orDur(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

func orWindow(w, def SendWindow) SendWindow {
	if w == (SendWindow{}) {
		return def
	}
	return w
}
