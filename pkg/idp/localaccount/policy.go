package localaccount

import (
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// Policy 可换的策略。字段的零值 = 默认值 (DefaultPolicy 给出全部默认值); 布尔开关都取「零值 = 安全或默认的一边」。
// 不可换的规则 (口令校验只有一个调用点、凭据相关失败对外同一个码、计数键是原文且维度互相独立、
// 码只存 HMAC 且一次性、不按邮箱认亲……) 不在这里, 也没有开关。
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
	// ConfirmOldEmail 改邮箱时还要旧地址的确认码 (账号原来有已验证的邮箱时: StartEmailChange 同时发一个确认码到旧地址,
	// ConfirmEmailChange 要两个码都对)。默认不要: 近期认证 + 新地址验证 + 通知旧地址已经够。
	ConfirmOldEmail bool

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
	// SendConcurrency 同时在投递中的信 (请求之外的 goroutine) 最多几封。到了上限的那一封不投递, 发它的失败事件
	// (verification.send_failed 或 email.notify_failed); 不让请求等, 也不另起排队。0 = 64。
	SendConcurrency int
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
	// Argon2Memory (KiB)、Argon2Time、Argon2Threads 新哈希的参数。0 = 19 MiB、2、1。调高之后, 还没再登录过的存量行
	// 按它自己的参数比对再补做差额 (工作量与「登录名不存在」相同)。调低时一次不要低于原来的 1/4: 参数高于当前 4 倍的
	// 存量行登录时按认不出的哈希处理 (一行坏数据不能让人反复用那个登录名把进程拖垮), 那些账号只能走找回。
	Argon2Memory  uint32
	Argon2Time    uint32
	Argon2Threads uint8
	// LegacyBcryptCost 存量 bcrypt 哈希补齐到的 cost (每次校验的工作量相同, 不让耗时标出没升级的老账号)。
	// 0 = 10; 确定没有 bcrypt 存量时设 -1 (不补齐, 省一次 bcrypt)。要不低于存量里最高的 cost: 更高的行补不齐,
	// 校验时发 password.legacy_cost_above_target。
	LegacyBcryptCost int
	// HashConcurrency 同时进行的口令哈希数。0 = GOMAXPROCS。
	HashConcurrency int
	// HashQueueTimeout 排队的上限, 超过回「被限」。0 = 5 秒。
	HashQueueTimeout time.Duration
}

// LoginPolicy 登录失败计数。账号维度阈值 10、封顶 20、每 5 分钟衰减 1 (最坏锁 55 分钟); 来源维度门槛 50。
// 衰减写在存储里 (CounterStore.BumpCounter): 零星的输错不会累积, 一次突发最多锁到封顶那么久。
type LoginPolicy struct {
	// Threshold、Ceiling、DecayInterval 账号维度 (按提交的登录名): 0 = 10、20、5 分钟。Ceiling 至少比 Threshold 大 1;
	// DecayInterval 是整秒、至少 1 秒。
	Threshold     int
	Ceiling       int
	DecayInterval time.Duration
	// SourceThreshold 来源维度 (同一来源的失败合计) 的门槛: 0 = 50。它挡的是「一个来源撞很多账号」, 同一来源下本来就有
	// 很多真实用户 (共享出口), 所以比账号维度高; 成功登录不清零它 (按衰减自然下降)。封顶比门槛高出的部分与账号维度相同
	// (Ceiling − Threshold), 衰减间隔同 DecayInterval: 两维最长都锁同样久。登录的人机验证默认在它此刻还剩的次数过半之后要求。
	SourceThreshold int
	// SourceDimension 按来源计数。来源认不准、所有人来源相同时 (所有请求经同一个转发), 它会把全站一起锁住:
	// 这时关掉。默认开。
	SourceDimension SourceDimensionMode
	// CorrectPasswordBypassesLockout 账号维度处于退避中时, 口令对了照样放行 (账号维度只挡错的那些)。
	// 默认 false: 退避期间口令对也回「被限」+ 还要等多久 (先做完与正常校验等量的哈希工作), 挡住对单个账号的
	// 在线猜测; 代价是任何人连错到阈值都能把别人的账号锁住 (最坏 55 分钟, 一直错就一直锁着)。被锁时本人的几条路:
	//   - 登录过的设备 (给了 Keys.Devices): 照样登, 找回也走得通, 都计在这台设备自己的键上;
	//   - 新设备: 找回 (完成时清零这个账号的计数)。发信名额与 6 位码能被同一个人用光, 信里的链接不会 (给了 Config.RecoveryLink);
	//   - 两样都没给: 只剩管理员发的设定码 (不按码限次)。
	// 来源维度被限时不论口令对错一律拒绝 (登录过的设备除外), 不受这个开关影响。
	CorrectPasswordBypassesLockout bool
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
	// PerAddressDaily 同一地址所有用途合计: 默认每天 10 次。找回单独算一份、上限相同: 别人拿这个邮箱去注册, 用不掉本人找回的名额
	// (所以别人能让一个邮箱一天收到的, 最多是这么多的两倍)。登录过的设备申请找回时, 每台设备各算一份、上限相同
	PerAddressDaily SendWindow
	// PerAccountOnDevicesDaily 同一个账号从登录过的设备 (Keys.Devices) 上申请找回, 几台合计: 默认每天 20 次。登录成功不限次, 每登录
	// 一次就是一台新的设备, 没有这份合计的话一个人就能用光全站的。没有这个账号有效凭据的人用不掉它; 用光时没带凭据的那一份还在
	PerAccountOnDevicesDaily SendWindow
	// PerSource 同一来源: 默认每小时 20 次 (登录过的设备申请找回不看它)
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
	// SetupTTL 设定码的有效期: 0 = 24 小时。
	SetupTTL time.Duration
	// SetupMaxAttempts 一个设定码最多试几次: 0 = 不限 (默认)。它是 128 位随机数, 猜不中, 由来源维度挡就够了; 限了次数,
	// 知道登录名的人连交几次错码就能把本人手里的那张作废。
	SetupMaxAttempts int
}

// FlowPolicy 流程。
type FlowPolicy struct {
	// TTL 一条流程从建立起的有效期。0 = 10 分钟。
	TTL time.Duration
	// MaxFailures 一条流程上允许的失败次数。0 = 5。
	MaxFailures int
}

// MaxRefreshReuseGrace SessionPolicy.RefreshReuseGrace 的上限。
const MaxRefreshReuseGrace = refreshreuse.MaxGrace

// SessionPolicy 库管的会话。
type SessionPolicy struct {
	// RefreshTTL refresh 的滚动有效期。0 = 30 天。
	RefreshTTL time.Duration
	// MaxLifetime 一条会话从建立起的总时长上限。0 = 90 天。
	MaxLifetime time.Duration
	// IdleTimeout 闲置上限; 0 = 不设。
	IdleTimeout time.Duration
	// RefreshReuseGrace 续期的重用宽限: 刚被换掉的那一张 refresh 在这段时间内再来, 不算重放, 交回已经发过的同一张 (另签 access)。
	// 给客户端没收到响应就重试、几个请求同时拿同一张来续用: 两边拿到的一样, 之后谁续都不掉线。下一张已经被用过、更早用过的、
	// 过了这段时间的, 照旧是重放。0 = 不开 (默认); 开着时 1 秒到 MaxRefreshReuseGrace, 建议 10 秒上下 (时刻存成整秒, 实际最多短
	// 一秒), 并给 Keys.RefreshTokens。代价: 这段时间里偷到旧令牌的一方也拿得到当前的那一张, 要到其中一方续过、另一方再来时才认出。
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
// 找回完成、邮箱改了 (发旧地址), 以及「加了一种登录方式」的 (凭设定码设了第一个口令, 第二阶段的开了第二因素、加了
// passkey) 不可关: 偷到会话的人悄悄加一种自己知道的登录方式, 本人只能从这封信知道。
type NotifyPolicy struct {
	Off []messages.Notice
}

// mandatoryNotices 不可关的通知。
var mandatoryNotices = []messages.Notice{
	messages.NoticeRecoveryCompleted, messages.NoticeEmailChanged, messages.NoticePasswordSet,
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
