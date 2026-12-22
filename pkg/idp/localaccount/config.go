package localaccount

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// Config 构造 Accounts 的全部输入。按开的功能给: 一样东西给了 (比如 Passwords), 它的功能就开了,
// 它要的其它东西在构造时核对, 缺了就报错。
type Config struct {
	// —— 用户模型 (应用实现) ——

	// Users 必填。
	Users UserReader
	// Identifiers 开口令登录时必填 (按标识找人); 开改邮箱、改用户名时还要能写。
	Identifiers IdentifierStore
	// Creator 开注册、邀请或管理员建号时。
	Creator LocalUserCreator
	// Profiles 开改资料时。
	Profiles ProfileWriter
	// Eraser 开注销 (Deletion.Delete、Admin.DeleteAccount) 时: 停用与删除用户。只清库自己那部分的应用
	// (Deletion.EraseLocalData) 不用给。
	Eraser account.Eraser

	// —— 登录方式的存储 ——

	// Passwords 给了 = 开口令: 要 Identifiers 与 LoginCounters。
	Passwords PasswordStore

	// —— 短期状态 (每一样单独选后端) ——

	// Flows 流程状态。只开「口令、无待办」时可以不给; Policy.RequireVerifiedEmail、Hooks.RequiredActions 都要它。
	Flows FlowStore
	// LoginCounters 登录失败计数 (开口令时必填)。
	LoginCounters CounterStore
	// SendCounters 发码限量与码的累计失败计数; nil = 与 LoginCounters 同一个。
	SendCounters CounterStore
	// Codes 验证码 (给了 = 开发码的流程: 要 Keys.Codes 与一个计数存储)。
	Codes CodeStore
	// LongCodes 设定码与找回信里的链接 (有效期长, 24 小时, 要放持久的后端: 经常发布的应用不能放内存); nil = 与 Codes 同一个。
	LongCodes CodeStore
	// Sessions 库管的会话; nil = 应用自己管会话。给了就要 IssueAccess。
	Sessions SessionStore
	// IssueAccess 签 access 令牌 (给了 Sessions 时必填): 建会话、续期、提升等级时库调它, 签在轮换之前。
	IssueAccess IssueAccess
	// Revoker 自己管会话的应用给: 改口令、找回之后踢掉会话, 登出所有人。
	Revoker SessionRevoker
	// Epochs 吊销纪元 (可选): 改口令、踢人之后让已签出的 access 令牌立即失效; nil 时只靠有效期兜底。
	Epochs EpochStore

	// —— 投递 ——

	// Messages 发信; nil = 没配发信 (要发信的流程回 CodeDeliveryUnavailable)。
	Messages MessageSender
	// Templates 信件模板; nil = 库自带的三语模板 (不带部署者信息: 要署名与联系邮箱就用
	// messages.DefaultCatalog(messages.CatalogOptions{Operator: …}) 建一份传进来)。
	Templates *messages.Catalog

	// RecoveryLink 把随机串拼成应用自己「设新口令」页面的地址, 放进找回的信里 (信里另有 6 位码, 任用其一)。nil = 不放链接。
	// 建议给: 6 位码能被别人试废, 每天的发信名额能被别人用光, 链接两样都不怕 —— 没有设备凭据的新设备只有它总走得通。
	//
	// 随机串只有字母、数字、- 与 _, 原样放进查询参数或片段: 原文写 string(token), 直接打印或拼进格式串得到的是占位文字。交回的要是
	// https 的绝对地址 (本机可以 http)、含着随机串原文; 不合规则时那封信只放码, 并发 recovery.link_invalid。域名取自部署的配置, ⛔ 不要取自请求的 Host: 那是申请的人随便写的, 本人点开就把随机串交给了他。
	//
	// 那个页面要做到:
	//   - ⛔ 打开链接只显示填新口令的表单, 提交时才调 Recovery.Complete: 邮箱的安全扫描会预先打开信里的链接, 一打开就用掉的话本人
	//     就用不了了;
	//   - 收到之后先把随机串从地址栏去掉 (history.replaceState, 或存进短期 cookie 再跳转一次); 地址里带着随机串的那个响应带
	//     Referrer-Policy: no-referrer;
	//   - 这个地址的查询串不写进访问日志。
	RecoveryLink func(token RecoveryLinkToken) string

	// —— 策略与钩子 ——

	Policy Policy
	// Admission 准入; nil = AdmitAll()。与上游首次建号共用 (AdmitUpstream)。
	Admission Admission
	// Challenge 人机验证 (可选)。
	Challenge ChallengeVerifier
	Hooks     Hooks
	// SessionsCheckedPerRequest 应用每次请求都从库里核对会话 (没有自包含的 access 令牌):
	// 这时 Epochs 为 nil 不算降级, 不发降级事件。
	SessionsCheckedPerRequest bool

	// —— 运行 ——

	// Keys 各用途的密钥; 只在开了对应功能时必填。
	Keys KeyRing
	// SourceKey 请求的来源 (通常是解析过的可信地址), 用于来源维度的计数与发码限量。返回空串 = 认不出:
	// 跳过来源维度并发事件。不给时启动日志记一条警告。
	//
	// 来源不为空但对所有人相同 (所有请求经同一个转发、又没信任转发头) 时, 来源维度会把全站一起锁住:
	// 库看不出这种情况, 要么修正 SourceKey, 要么关掉来源维度 (Policy.Login.SourceDimension)。
	SourceKey func(ctx context.Context) string
	// Events 事件 (在请求的 ctx 里同步调, 动作做完之后); nil = 不通知。例外: 请求之外的投递失败
	// (verification.send_failed、email.notify_failed) 在投递的 goroutine 里发, ctx 与请求脱钩 ——
	// 所以观察者要能被并发调用。
	Events audit.Observer
	// Logger nil = 写日志那一刻的 slog.Default()。
	Logger *slog.Logger
	// Locale 这次请求用哪种语言发信 (zh-CN、zh、ja、en……, 由模板协商成支持的一种); nil 或返回空串 = DefaultLocale。
	Locale func(ctx context.Context) string
	// DefaultLocale 没有指定语言时用的语言; 空 = 模板的默认 (库自带的是 en)。必须是模板支持的语言之一。
	DefaultLocale string
	// Clock nil = time.Now。
	Clock func() time.Time
}

// Hooks 应用的钩子。
type Hooks struct {
	// RequiredActions 登录的认证通过之后, 应用要求的待办 (同意条款之类, 名字由应用起)。
	// 返回错误时这次登录失败 (CodeLookupUnavailable)。也可以交回库自己的 ActionChangePassword、ActionVerifyEmail; 交回现在完成
	// 不了的 (ActionEnableSecondFactor, 或没配发信却要验邮箱) 时登录报 CodeMisconfigured, 不把人放进做不完的待办里。
	RequiredActions func(ctx context.Context, user *account.User, auth Authentication) ([]RequiredAction, error)
	// BeforeUsernameChange 改用户名之前问一声; 返回错误即否决 (原样交还给调用方)。
	BeforeUsernameChange func(ctx context.Context, userID account.UserID, newUsername string) error
}

var errConfig = errors.New("配置不合法")

func configErr(format string, args ...any) error {
	return wrapError(CodeMisconfigured, fmt.Sprintf(format, args...), errConfig)
}

// sendCounters 发码限量与累计失败用的计数存储。
func (c Config) sendCounters() CounterStore {
	if c.SendCounters != nil {
		return c.SendCounters
	}
	return c.LoginCounters
}

// longCodes 设定码用的存储。
func (c Config) longCodes() CodeStore {
	if c.LongCodes != nil {
		return c.LongCodes
	}
	return c.Codes
}

// validate 核对开了的功能要的东西都给了。不访问网络、不读写存储。
func (c Config) validate(p Policy) error {
	switch {
	case c.Users == nil:
		return configErr("必须给 Users")
	case c.Passwords != nil && c.Identifiers == nil:
		return configErr("开口令登录要 Identifiers (按标识找人)")
	case c.Passwords != nil && c.LoginCounters == nil:
		return configErr("开口令登录要 LoginCounters (失败计数)")
	case c.Codes != nil && c.sendCounters() == nil:
		return configErr("开发码的流程要 SendCounters 或 LoginCounters (发码限量)")
	case c.LongCodes != nil && c.Codes == nil:
		return configErr("给了 LongCodes 却没给 Codes")
	case p.Registration != RegistrationClosed && c.Creator == nil:
		return configErr("注册方式 %q 要 Creator (建号)", p.Registration)
	case p.Registration != RegistrationClosed && c.Codes == nil:
		return configErr("注册方式 %q 要 Codes (验证邮箱的码、设定码)", p.Registration)
	case p.Registration != RegistrationClosed && c.Passwords == nil:
		return configErr("注册方式 %q 要 Passwords (本人设口令)", p.Registration)
	case p.RequireVerifiedEmail && c.Flows == nil:
		return configErr("Policy.RequireVerifiedEmail 要 Flows (登录后的待办)")
	case p.RequireVerifiedEmail && (c.Identifiers == nil || c.Codes == nil || c.Messages == nil):
		return configErr("Policy.RequireVerifiedEmail 要 Identifiers、Codes 与 Messages (发验证码; 缺了的话没验证过的人永远登录不了)")
	case c.Hooks.RequiredActions != nil && c.Flows == nil:
		return configErr("Hooks.RequiredActions 要 Flows (登录后的待办)")
	case p.SecondFactor == SecondFactorRequired:
		// 第二因素在第二阶段才有: 现在开了也完成不了「必须开第二因素」这项待办, 等于谁都登录不了
		return configErr("必须开第二因素的策略在这个版本还不可用")
	case c.Sessions != nil && c.Revoker != nil:
		return configErr("Sessions 与 Revoker 只给一个 (库管会话时由它吊销)")
	case c.Sessions != nil && c.IssueAccess == nil:
		return configErr("库管会话要 IssueAccess (签 access 令牌)")
	}
	if c.Codes != nil {
		if err := c.Keys.Codes.validate("Keys.Codes", minKeyBytes); err != nil {
			return wrapError(CodeMisconfigured, "开发码的流程要验证码的 HMAC 密钥", err)
		}
	}
	if c.Keys.Devices.configured() {
		if err := c.Keys.Devices.validate("Keys.Devices", device.MinKeyBytes); err != nil {
			return wrapError(CodeMisconfigured, "登录过的设备的凭据要密钥", err)
		}
	}
	if c.Sessions != nil && p.Sessions.RefreshReuseGrace > 0 {
		if err := c.Keys.RefreshTokens.validate("Keys.RefreshTokens", refreshreuse.MinKeyBytes); err != nil {
			return wrapError(CodeMisconfigured, "开续期的重用宽限要派生 refresh 的密钥", err)
		}
	}
	return nil
}
