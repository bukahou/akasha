// Package verification 一次性的码: 生成、只存 HMAC、校验、一次性消费。
//
// (用途, 主体) 充当选择器, 区分「根本没有」与「找到但不对」:
//
//	(主体, 用途) 下没有未消费的行 → 根本没有 → 拒绝, 不计在任何人头上 (没有对象可计, 记在占位的行上, 见 decoy.go)
//	有行, 校验不过              → 找到但不对 → 计一次, 到上限作废
//	有行, 校验通过              → 交出凭据 (Proof), 业务写入之后再消费
//
// 猜码只能消耗那一行的几次机会, 猜一个不存在的主体消耗不到谁的机会。对外这几种失败都是同一个错误。
package verification

import (
	"context"
	"errors"
	"time"
)

// MaxPayloadBytes 库放进 Record.Payload 的最长多少字节: 设定码的原因 (6)、口令指纹 (43)、地址 (254) 与两个空格。
const MaxPayloadBytes = 305

// Record 一条码的非机密视图: 不含码, 不含哈希。
type Record struct {
	ID      string
	Purpose string
	// Subject 归属: 已有用户用用户编号; 注册时用户还不存在, 用地址。
	Subject string
	// Payload 附带数据 (如改邮箱时的新地址、找回码与设定码里发码那一刻的口令指纹与发往的地址)。最长 MaxPayloadBytes
	// (305) 字节, 列宽至少留 512 字节。原样存取: 不截断, 不去首尾空白
	// (交回给管理员的设定码以空格结尾)。写不下时要报错, 不能存成别的值。
	Payload   string
	Attempts  int
	ExpiresAt time.Time
}

// Store 码的存储。参数里只有哈希, 「存明文」在类型上写不出来。
type Store interface {
	// IssueCode 写入一条新记录。实现必须先作废同 (主体, 用途) 的未消费行: 一人一码, 重发即覆盖。
	IssueCode(ctx context.Context, rec Record, hash []byte) (id string, err error)
	// FindPendingCode 取该 (用途, 主体) 下未消费的行及其哈希; 没有时 found 为 false, 不是错误。
	FindPendingCode(ctx context.Context, purpose, subject string) (rec Record, hash []byte, found bool, err error)
	// BumpCodeAttempts 原子加一, 返回加之后的值。
	BumpCodeAttempts(ctx context.Context, id string) (int, error)
	// ConsumeCode 一次性消费: 单条原子语句、按受影响行数判定, 并发拿同一个码只能有一个成功。
	ConsumeCode(ctx context.Context, id string, at time.Time) (bool, error)
}

var (
	// ErrInvalidCode 码无效。「根本没有」「码不对」「试太多次」「已过期」对外都是它; 原因只在 *InvalidError 里。
	ErrInvalidCode = errors.New("验证码无效或已过期")
	// ErrAlreadyConsumed 凭据对应的码已被消费 (并发里另一方先用掉了)。
	ErrAlreadyConsumed = errors.New("验证码已被消费")
	// ErrStore 存储失败。
	ErrStore = errors.New("验证码存储失败")
	// ErrInvalidProof 凭据不是 Verify 给出的。
	ErrInvalidProof = errors.New("无效的验证凭据")
	// ErrConfig 构造参数不合法。
	ErrConfig = errors.New("验证码配置不合法")
)

// Reason 码无效的内部原因, 门面据此发事件; 对外不区分。
type Reason int

const (
	// ReasonNotFound 没有未消费的行 (或提交的码是空串)。
	ReasonNotFound Reason = iota + 1
	// ReasonExpired 有行但已过期。
	ReasonExpired
	// ReasonExhausted 这一行已试到上限, 或这个 (用途, 主体) 跨重发累计的失败已到上限;
	// Verify 在这一次把它试到上限时也报它。
	ReasonExhausted
	// ReasonMismatch 码不对 (已计一次)。
	ReasonMismatch
)

// InvalidError 码无效, 带内部原因。errors.Is(err, ErrInvalidCode) 为真。
type InvalidError struct {
	Reason Reason
	// CountErr 计次 (按行或累计) 读写失败时的存储错误 (这次尝试可能没计上, 门面要留痕); 对外仍是码无效。
	CountErr error
}

func (e *InvalidError) Error() string { return ErrInvalidCode.Error() }

// Is 让 errors.Is(err, ErrInvalidCode) 成立。
func (e *InvalidError) Is(target error) bool { return target == ErrInvalidCode }

// Proof 「码已校验通过」的凭据, 只能从 Verify 拿到 (id 不导出, 包外构造不出有效的凭据)。
type Proof struct {
	id      string
	Purpose string
	Subject string
	Payload string
	// CountErr 校验通过了, 但累计失败计数的读写出错 (门面留痕)。
	CountErr error
}

func (p Proof) valid() bool { return p.id != "" }

// Format 码的样子。
type Format int

const (
	// FormatDigits 6 位数字 (邮件里的验证码)。熵低, 靠尝试上限与跨重发累计的失败上限撑着。
	FormatDigits Format = iota
	// FormatSetup 设定码 (邀请、管理员发起的重置): 128 位随机数的 base32 (26 个字符)。有效期长、
	// 可能经人手转交, 所以不能是 6 位数字。核对时不分大小写、忽略空格与连字符 (转抄时常带上)。
	FormatSetup
	// FormatLink 链接里的随机串 (见 link.go): 用 IssueLink 写入。
	FormatLink
)

// FailureCounter 跨重发累计的失败计数 (按 用途 + 主体 一个键)。重发新码不清零: 否则每重发一次,
// 攻击方就多得一轮猜的机会。窗口由实现定。
type FailureCounter interface {
	// BumpFailures 原子地计一次, 交回计之后、当前窗口内的次数 (并发的各自拿到不同的值)。窗口过了不靠先清零再计:
	// 清零与计数之间并发的请求会互相清掉对方的计数。
	BumpFailures(ctx context.Context, key string, now time.Time) (int, error)
	// ResetFailures 清零 (校验成功、认领到码之后)。
	ResetFailures(ctx context.Context, key string) error
}

// Options 构造参数。
type Options struct {
	Store Store
	// Current 签发用的 HMAC 密钥; Previous 轮换期间仍然认的旧密钥 (校验时依次试)。表里不存密钥编号, 所以轮换不改表。
	Current  []byte
	Previous [][]byte
	Format   Format
	TTL      time.Duration
	// MaxAttempts 一个码最多试几次 (按行计, 与试了几把密钥无关)。0 = 不限, 只给设定码与链接: 128 位以上的随机数猜不中,
	// 按码限次只会让别人把本人手里的码试废。
	MaxAttempts int
	// Failures 跨重发累计的失败计数; nil = 只按行计。
	Failures FailureCounter
	// FailureLimit 当前窗口内 (窗口由 Failures 定) 累计失败到这么多次, 这个 (用途, 主体) 的码一律无效,
	// 直到窗口过去或校验成功一次。Failures 不为 nil 时必须为正。
	FailureLimit int
	Now          func() time.Time
}
