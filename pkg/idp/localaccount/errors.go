package localaccount

import (
	"errors"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
)

// Code 错误码: 封闭枚举, 字符串值稳定, 发布后不改 (应用按字符串值把它映射成自己的错误形状)。
// 它是给程序判断的标识, 不是给用户看的文案。
//
// Code 本身实现 error, 所以可以 errors.Is(err, localaccount.CodeThrottled)。
type Code string

const (
	// CodeInvalidCredentials 凡与凭据相关的失败: 口令不对、登录名不存在、账号没有口令。对外不可区分。
	CodeInvalidCredentials Code = "invalid_credentials"
	// CodeThrottled 被限: 失败次数到了退避、发码到了限量、口令哈希排队超时。*Error.RetryAfter 是还要等多久,
	// Dimension 是哪一维。不存在的登录名同样会被计数与限住, 所以「被限」不泄露账号是否存在。
	CodeThrottled Code = "throttled"
	// CodeAccountDisabled 账号不可用 (应用停用、封禁)。只在凭据核对通过之后才报。
	CodeAccountDisabled Code = "account_disabled"
	// CodeLookupUnavailable 存储不可用。与凭据无关, 单独一个码: 合并进凭据无效的话, 一次数据库故障在监控里
	// 看起来就是「所有人都输错了口令」。
	CodeLookupUnavailable Code = "lookup_unavailable"
	// CodeAdmissionDenied 准入拒绝 (不准建号)。
	CodeAdmissionDenied Code = "admission_denied"
	// CodeMisconfigured 配置缺失或不合法 (构造时), 或调用了没有配置的功能。
	CodeMisconfigured Code = "misconfigured"
	// CodeInvalidCode 码无效: 根本没有、码不对、试太多次、已过期, 对外都是它。
	CodeInvalidCode Code = "invalid_code"
	// CodeUsernameTaken 用户名已被占用 (用户名本来就公开, 明说无妨)。
	CodeUsernameTaken Code = "username_taken"
	// CodeEmailTaken 邮箱已被占用。只在已证明是这个邮箱的主人 (验过码) 之后、写入撞唯一约束时报;
	// 发码阶段对已占用的邮箱照常成功 (并通知主人)。
	CodeEmailTaken Code = "email_taken"
	// CodePasswordRejected 新口令不符合规则; *Error.Problems 列出每一个问题。
	CodePasswordRejected Code = "password_rejected"
	// CodeReauthRequired 敏感操作要近期认证: 交来的认证结果不够新、等级不够或不是同一个人。应用走一遍 StepUp 再来。
	CodeReauthRequired Code = "reauth_required"
	// CodeLastSignInMethod 这是账号仅剩的一种登录方式, 不能去掉。
	CodeLastSignInMethod Code = "last_sign_in_method"
	// CodeIdentityTaken 这个上游身份已经属于另一个账号 (不合并)。
	CodeIdentityTaken Code = "identity_taken"
	// CodeIdentityNotLinked 要解绑的上游身份没有绑在这个账号上 (provider 要的是身份键)
	CodeIdentityNotLinked Code = "identity_not_linked"
	// CodeMethodNotAllowed 策略不允许这种方式或这个操作 (如注册关闭、近期认证的这一步不能用这种方式)。
	CodeMethodNotAllowed Code = "method_not_allowed"
	// CodeFlowExpired 流程句柄无效: 不存在、已走过、已过期、失败次数到了上限。应用从头开始。
	CodeFlowExpired Code = "flow_expired"
	// CodeActionRequired 流程还没走完 (还有待办), 拿不到认证结果。
	CodeActionRequired Code = "action_required"
	// CodeSecondFactorRequired 要第二因素 (第二阶段)。
	CodeSecondFactorRequired Code = "second_factor_required"
	// CodeDeliveryUnavailable 发信没配, 或此刻不可用 (在任何账号查找之前判断, 与账号无关)。
	CodeDeliveryUnavailable Code = "delivery_unavailable"
	// CodeDeliveryFailed 同步投递失败 (只有管理员发起的发信是同步的)。
	CodeDeliveryFailed Code = "delivery_failed"
	// CodeChallengeFailed 人机验证没通过。
	CodeChallengeFailed Code = "challenge_failed"
	// CodeUserNotFound 用户不存在。只在管理面与已认证的调用里报 (对外的流程不区分账号存不存在)。
	CodeUserNotFound Code = "user_not_found"
	// CodeInvalidRequest 请求本身不完整或不合法 (缺字段、格式不对)。
	CodeInvalidRequest Code = "invalid_request"
	// CodeInvalidUsername 用户名不符合规则。
	CodeInvalidUsername Code = "invalid_username"
	// CodeInvalidEmail 邮箱地址不合法。
	CodeInvalidEmail Code = "invalid_email"
)

// AllCodes 全部错误码 (应用做穷举映射测试用)。
func AllCodes() []Code {
	return []Code{
		CodeInvalidCredentials, CodeThrottled, CodeAccountDisabled, CodeLookupUnavailable, CodeAdmissionDenied,
		CodeMisconfigured, CodeInvalidCode, CodeUsernameTaken, CodeEmailTaken, CodePasswordRejected,
		CodeReauthRequired, CodeLastSignInMethod, CodeIdentityTaken, CodeIdentityNotLinked, CodeMethodNotAllowed, CodeFlowExpired,
		CodeActionRequired, CodeSecondFactorRequired, CodeDeliveryUnavailable, CodeDeliveryFailed, CodeChallengeFailed,
		CodeUserNotFound, CodeInvalidRequest, CodeInvalidUsername, CodeInvalidEmail,
	}
}

// Error 让 Code 可以直接拿去 errors.Is。
func (c Code) Error() string { return string(c) }

var httpStatus = map[Code]int{
	CodeInvalidCredentials:   http.StatusUnauthorized,
	CodeThrottled:            http.StatusTooManyRequests,
	CodeAccountDisabled:      http.StatusForbidden,
	CodeLookupUnavailable:    http.StatusServiceUnavailable,
	CodeAdmissionDenied:      http.StatusForbidden,
	CodeMisconfigured:        http.StatusInternalServerError,
	CodeInvalidCode:          http.StatusBadRequest,
	CodeUsernameTaken:        http.StatusConflict,
	CodeEmailTaken:           http.StatusConflict,
	CodePasswordRejected:     http.StatusUnprocessableEntity,
	CodeReauthRequired:       http.StatusUnauthorized,
	CodeLastSignInMethod:     http.StatusConflict,
	CodeIdentityTaken:        http.StatusConflict,
	CodeIdentityNotLinked:    http.StatusNotFound,
	CodeMethodNotAllowed:     http.StatusForbidden,
	CodeFlowExpired:          http.StatusBadRequest,
	CodeActionRequired:       http.StatusForbidden,
	CodeSecondFactorRequired: http.StatusUnauthorized,
	CodeDeliveryUnavailable:  http.StatusServiceUnavailable,
	CodeDeliveryFailed:       http.StatusBadGateway,
	CodeChallengeFailed:      http.StatusBadRequest,
	CodeUserNotFound:         http.StatusNotFound,
	CodeInvalidRequest:       http.StatusBadRequest,
	CodeInvalidUsername:      http.StatusUnprocessableEntity,
	CodeInvalidEmail:         http.StatusUnprocessableEntity,
}

// HTTPStatus 一个码通常对应的 HTTP 状态 (便利函数; 用别的协议的应用自己维护映射)。认不出的码给 500。
func HTTPStatus(c Code) int {
	if s, ok := httpStatus[c]; ok {
		return s
	}
	return http.StatusInternalServerError
}

// Dimension 被限的是哪一维 (只给应用打日志与选文案)。
type Dimension string

const (
	DimensionAccount Dimension = "account"
	DimensionSource  Dimension = "source"
	DimensionAddress Dimension = "address"
	DimensionGlobal  Dimension = "global"
)

// 新口令的问题 (PasswordProblem.Problem 的取值, 字符串稳定)。
const (
	ProblemTooShort          = passwordhash.ProblemTooShort          // Params: min
	ProblemTooLong           = passwordhash.ProblemTooLong           // Params: max
	ProblemCommon            = passwordhash.ProblemCommon            // 在常用口令表里
	ProblemSameAsIdentifier  = passwordhash.ProblemSameAsIdentifier  // 与用户名、邮箱 (或其 @ 之前的部分) 相同
	ProblemInvalidCharacters = passwordhash.ProblemInvalidCharacters // 含不允许的字符 (控制字符等)
	ProblemBreached          = "breached"                            // 出现在泄露库里 (策略是拒绝时); Params: count
)

// AllProblems 全部口令问题。
func AllProblems() []string {
	return []string{ProblemTooShort, ProblemTooLong, ProblemCommon, ProblemSameAsIdentifier, ProblemInvalidCharacters, ProblemBreached}
}

// PasswordProblem 新口令的一个问题。
type PasswordProblem struct {
	// Field 哪个输入 (目前总是 "password")
	Field string
	// Problem 见 Problem* 常量
	Problem string
	// Params 给文案用的参数 (如 {"min": 8})
	Params map[string]int
}

// Error 本模块对外的错误。应用用 errors.As 取出 Code 与结构化字段, 或用 errors.Is(err, Code*) 判断。
type Error struct {
	Code Code
	// Problems 新口令的问题 (CodePasswordRejected)
	Problems []PasswordProblem
	// RetryAfter 被限时还要等多久 (最坏情况的估计, 已取整到分钟; CodeThrottled)
	RetryAfter time.Duration
	// Dimension 被限的是哪一维 (CodeThrottled)
	Dimension Dimension

	msg   string
	cause error
}

func (e *Error) Error() string {
	s := string(e.Code)
	if e.msg != "" {
		s += ": " + e.msg
	}
	if e.cause != nil {
		s += ": " + e.cause.Error()
	}
	return s
}

// Unwrap 底层原因 (存储错误等; 给日志)。
func (e *Error) Unwrap() error { return e.cause }

// Is 与同一个 Code 相等。
func (e *Error) Is(target error) bool {
	c, ok := target.(Code)
	return ok && c == e.Code
}

// NewError 给应用的存储实现用: 把撞唯一约束之类的情况报成带码的错误 (如 CodeUsernameTaken、CodeEmailTaken、
// CodeIdentityTaken)。业务规则的错误由本模块自己产生, 应用不替它决定「这算不算凭据无效」。
func NewError(code Code, msg string) error { return &Error{Code: code, msg: msg} }

// CodeOf 取出 err 带的码; 不是本模块的错误时返回空串。
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	var c Code
	if errors.As(err, &c) {
		return c
	}
	return ""
}

func newError(code Code, msg string) *Error { return &Error{Code: code, msg: msg} }

func wrapError(code Code, msg string, cause error) *Error {
	return &Error{Code: code, msg: msg, cause: cause}
}
