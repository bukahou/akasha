// Package verification 一次性的码: 生成、只存 HMAC、校验、一次性消费。
//
// (用途, 主体) 充当选择器, 区分「根本没有」与「找到但不对」:
//
//	(主体, 用途) 下没有未消费的行 → 根本没有 → 拒绝, 不计次 (没有对象可计)
//	有行, 校验不过              → 找到但不对 → 计一次, 到上限作废
//	有行, 校验通过              → 交出凭据 (Proof), 业务写入之后再消费
//
// 猜码只能消耗那一行的几次机会, 猜一个不存在的主体什么都消耗不到。对外这几种失败都是同一个错误。
package verification

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Record 一条码的非机密视图: 不含码, 不含哈希。
type Record struct {
	ID      string
	Purpose string
	// Subject 归属: 已有用户用用户编号; 注册时用户还不存在, 用地址。
	Subject string
	// Payload 附带数据 (如改邮箱时的新地址、找回时码发往的地址)。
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
)

// FailureCounter 跨重发累计的失败计数 (按 用途 + 主体 一个键)。重发新码不清零: 否则每重发一次,
// 攻击方就多得一轮猜的机会。
type FailureCounter interface {
	// PeekFailures 只读; 没有时 count 为 0。
	PeekFailures(ctx context.Context, key string) (count int, firstAt time.Time, err error)
	BumpFailures(ctx context.Context, key string, now time.Time) (int, error)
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
	// MaxAttempts 一个码最多试几次 (按行计, 与试了几把密钥无关)。
	MaxAttempts int
	// Failures 跨重发累计的失败计数; nil = 只按行计。
	Failures FailureCounter
	// FailureLimit 在 FailureWindow 内 (从第一次失败起) 累计失败到这么多次, 这个 (用途, 主体) 的码一律无效,
	// 直到窗口过去或校验成功一次。Failures 不为 nil 时必须为正。
	FailureLimit  int
	FailureWindow time.Duration
	Now           func() time.Time
}

// Codes 码的签发、校验与消费。
type Codes struct {
	o Options
}

// minKeyBytes HMAC 密钥的下限。6 位码只有 10^6 种可能, 库泄露时裸哈希瞬间可破;
// 密钥不在库里, 没有它库里的哈希就是随机数。
const minKeyBytes = 16

// NewCodes 构造。
func NewCodes(o Options) (*Codes, error) {
	switch {
	case o.Store == nil:
		return nil, fmt.Errorf("%w: 没有存储", ErrConfig)
	case len(o.Current) < minKeyBytes:
		return nil, fmt.Errorf("%w: HMAC 密钥至少 %d 字节", ErrConfig, minKeyBytes)
	case o.TTL <= 0 || o.MaxAttempts <= 0:
		return nil, fmt.Errorf("%w: 有效期与尝试上限必须为正", ErrConfig)
	case o.Failures != nil && (o.FailureLimit <= 0 || o.FailureWindow <= 0):
		return nil, fmt.Errorf("%w: 跨重发累计的失败上限与窗口必须为正", ErrConfig)
	case o.Format != FormatDigits && o.Format != FormatSetup:
		return nil, fmt.Errorf("%w: 未知的码格式", ErrConfig)
	case o.Now == nil:
		return nil, fmt.Errorf("%w: 没有时钟", ErrConfig)
	}
	for _, k := range o.Previous {
		if len(k) < minKeyBytes {
			return nil, fmt.Errorf("%w: 旧的 HMAC 密钥至少 %d 字节", ErrConfig, minKeyBytes)
		}
	}
	return &Codes{o: o}, nil
}

// Hash 存储用的哈希: HMAC-SHA256(密钥, 用途 \0 主体 \0 码)。用途与主体参与输入, 同一个码在不同用途、
// 不同主体下哈希不同。这个格式是持久格式, 改了就认不出在途的码。
func Hash(key []byte, purpose, subject, code string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write([]byte(subject))
	mac.Write([]byte{0})
	mac.Write([]byte(code))
	return mac.Sum(nil)
}

// GenerateCode 6 位数字 (crypto/rand, 保留前导零)。
func GenerateCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("生成验证码失败: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// setupCodeBytes 设定码的随机字节数 (128 位)。
const setupCodeBytes = 16

// GenerateSetupCode 设定码: 128 位随机数的 base32 (大写字母与 2–7, 26 个字符, 无填充)。
func GenerateSetupCode() (string, error) {
	b := make([]byte, setupCodeBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成设定码失败: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// canonical 核对前统一码的写法: 设定码不分大小写、去掉空格与连字符; 数字码原样。
func (c *Codes) canonical(code string) string {
	if c.o.Format != FormatSetup {
		return code
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == '-':
			return -1
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, code)
}

func (c *Codes) generate() (string, error) {
	if c.o.Format == FormatSetup {
		return GenerateSetupCode()
	}
	return GenerateCode()
}

// Issue 生成一个码并写入, 返回明文码 (只交给投递或交回调用方)。签发只用当前密钥。
func (c *Codes) Issue(ctx context.Context, purpose, subject, payload string) (string, error) {
	code, err := c.generate()
	if err != nil {
		return "", err
	}
	rec := Record{Purpose: purpose, Subject: subject, Payload: payload, ExpiresAt: c.o.Now().Add(c.o.TTL)}
	if _, err := c.o.Store.IssueCode(ctx, rec, Hash(c.o.Current, purpose, subject, code)); err != nil {
		return "", fmt.Errorf("%w: 写入: %w", ErrStore, err)
	}
	return code, nil
}

// FailureKey 跨重发累计失败的键 (用途 + 主体)。
func FailureKey(purpose, subject string) string { return "code:" + purpose + ":" + subject }

// Verify 校验一个码; 通过时交出凭据, 此时不消费 (业务写入成功之后再 Consume)。
func (c *Codes) Verify(ctx context.Context, purpose, subject, code string) (Proof, error) {
	code = c.canonical(code)
	if code == "" {
		return Proof{}, &InvalidError{Reason: ReasonNotFound}
	}
	now := c.o.Now()
	exhausted, countErr := c.cumulativeExhausted(ctx, purpose, subject, now)
	rec, hash, found, err := c.o.Store.FindPendingCode(ctx, purpose, subject)
	if err != nil {
		return Proof{}, fmt.Errorf("%w: 查询: %w", ErrStore, err)
	}
	switch {
	case !found:
		return Proof{}, &InvalidError{Reason: ReasonNotFound, CountErr: countErr}
	case !now.Before(rec.ExpiresAt):
		return Proof{}, &InvalidError{Reason: ReasonExpired, CountErr: countErr}
	case exhausted || rec.Attempts >= c.o.MaxAttempts:
		return Proof{}, &InvalidError{Reason: ReasonExhausted, CountErr: countErr}
	}
	if !c.matches(hash, purpose, subject, code) {
		return Proof{}, c.recordMismatch(ctx, rec.ID, purpose, subject, now)
	}
	if c.o.Failures != nil {
		if err := c.o.Failures.ResetFailures(ctx, FailureKey(purpose, subject)); err != nil {
			countErr = errors.Join(countErr, err)
		}
	}
	return Proof{id: rec.ID, Purpose: purpose, Subject: subject, Payload: rec.Payload, CountErr: countErr}, nil
}

// matches 先试当前密钥, 再依次试旧密钥; 每一把都定时比对。
func (c *Codes) matches(stored []byte, purpose, subject, code string) bool {
	if subtle.ConstantTimeCompare(stored, Hash(c.o.Current, purpose, subject, code)) == 1 {
		return true
	}
	for _, k := range c.o.Previous {
		if subtle.ConstantTimeCompare(stored, Hash(k, purpose, subject, code)) == 1 {
			return true
		}
	}
	return false
}

// cumulativeExhausted 这个 (用途, 主体) 在窗口内累计的失败是否已到上限。计数存储出错时不算到上限
// (fail-open, 仍有按行的上限兜着), 错误带出去给门面留痕。
func (c *Codes) cumulativeExhausted(ctx context.Context, purpose, subject string, now time.Time) (bool, error) {
	if c.o.Failures == nil {
		return false, nil
	}
	n, firstAt, err := c.o.Failures.PeekFailures(ctx, FailureKey(purpose, subject))
	if err != nil {
		return false, err
	}
	return n >= c.o.FailureLimit && now.Sub(firstAt) < c.o.FailureWindow, nil
}

// recordMismatch 码不对: 给这一行计一次, 并给 (用途, 主体) 累计一次 (窗口过了先清零)。
func (c *Codes) recordMismatch(ctx context.Context, id, purpose, subject string, now time.Time) error {
	ie := &InvalidError{Reason: ReasonMismatch}
	n, err := c.o.Store.BumpCodeAttempts(ctx, id)
	if err != nil {
		ie.CountErr = err
	} else if n >= c.o.MaxAttempts {
		ie.Reason = ReasonExhausted
	}
	if c.o.Failures == nil {
		return ie
	}
	key := FailureKey(purpose, subject)
	if _, firstAt, err := c.o.Failures.PeekFailures(ctx, key); err == nil && !firstAt.IsZero() && now.Sub(firstAt) >= c.o.FailureWindow {
		if err := c.o.Failures.ResetFailures(ctx, key); err != nil {
			ie.CountErr = errors.Join(ie.CountErr, err)
		}
	}
	total, err := c.o.Failures.BumpFailures(ctx, key, now)
	switch {
	case err != nil:
		ie.CountErr = errors.Join(ie.CountErr, err)
	case total >= c.o.FailureLimit:
		ie.Reason = ReasonExhausted
	}
	return ie
}

// Consume 一次性消费; 并发下只有一方成功, 其余得到 ErrAlreadyConsumed。
func (c *Codes) Consume(ctx context.Context, p Proof) error {
	if !p.valid() {
		return ErrInvalidProof
	}
	ok, err := c.o.Store.ConsumeCode(ctx, p.id, c.o.Now())
	if err != nil {
		return fmt.Errorf("%w: 消费: %w", ErrStore, err)
	}
	if !ok {
		return ErrAlreadyConsumed
	}
	return nil
}
