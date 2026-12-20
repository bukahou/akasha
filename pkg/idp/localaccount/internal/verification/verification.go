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
	"errors"
	"fmt"
	"math/big"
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
	// ReasonExhausted 这一行已试到上限; Verify 在这一次把它试到上限时也报它。
	ReasonExhausted
	// ReasonMismatch 码不对 (已计一次)。
	ReasonMismatch
)

// InvalidError 码无效, 带内部原因。errors.Is(err, ErrInvalidCode) 为真。
type InvalidError struct {
	Reason Reason
	// CountErr 码不对、但给这一行计次失败时的存储错误 (这次尝试没计上, 门面要留痕); 对外仍是码无效。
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
}

func (p Proof) valid() bool { return p.id != "" }

// Codes 码的签发、校验与消费。
type Codes struct {
	store       Store
	pepper      []byte
	ttl         time.Duration
	maxAttempts int
	now         func() time.Time
}

// minPepperBytes HMAC 密钥的下限。6 位码只有 10^6 种可能, 库泄露时裸哈希瞬间可破;
// 密钥不在库里, 没有它库里的哈希就是随机数。
const minPepperBytes = 16

// NewCodes 构造。ttl 与 maxAttempts 必须为正。
func NewCodes(store Store, pepper []byte, ttl time.Duration, maxAttempts int, now func() time.Time) (*Codes, error) {
	switch {
	case store == nil:
		return nil, fmt.Errorf("%w: 没有存储", ErrConfig)
	case len(pepper) < minPepperBytes:
		return nil, fmt.Errorf("%w: HMAC 密钥至少 %d 字节", ErrConfig, minPepperBytes)
	case ttl <= 0 || maxAttempts <= 0:
		return nil, fmt.Errorf("%w: 有效期与尝试上限必须为正", ErrConfig)
	case now == nil:
		return nil, fmt.Errorf("%w: 没有时钟", ErrConfig)
	}
	return &Codes{store: store, pepper: pepper, ttl: ttl, maxAttempts: maxAttempts, now: now}, nil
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

// Issue 生成一个码并写入, 返回明文码 (只交给投递)。
func (c *Codes) Issue(ctx context.Context, purpose, subject, payload string) (string, error) {
	code, err := GenerateCode()
	if err != nil {
		return "", err
	}
	rec := Record{Purpose: purpose, Subject: subject, Payload: payload, ExpiresAt: c.now().Add(c.ttl)}
	if _, err := c.store.IssueCode(ctx, rec, Hash(c.pepper, purpose, subject, code)); err != nil {
		return "", fmt.Errorf("%w: 写入: %w", ErrStore, err)
	}
	return code, nil
}

// Verify 校验一个码; 通过时交出凭据, 此时不消费 (业务写入成功之后再 Consume)。
func (c *Codes) Verify(ctx context.Context, purpose, subject, code string) (Proof, error) {
	if code == "" {
		return Proof{}, &InvalidError{Reason: ReasonNotFound}
	}
	rec, hash, found, err := c.store.FindPendingCode(ctx, purpose, subject)
	if err != nil {
		return Proof{}, fmt.Errorf("%w: 查询: %w", ErrStore, err)
	}
	if !found {
		return Proof{}, &InvalidError{Reason: ReasonNotFound}
	}
	if !c.now().Before(rec.ExpiresAt) {
		return Proof{}, &InvalidError{Reason: ReasonExpired}
	}
	if rec.Attempts >= c.maxAttempts {
		return Proof{}, &InvalidError{Reason: ReasonExhausted}
	}
	if subtle.ConstantTimeCompare(hash, Hash(c.pepper, purpose, subject, code)) != 1 {
		n, err := c.store.BumpCodeAttempts(ctx, rec.ID)
		if err != nil {
			return Proof{}, &InvalidError{Reason: ReasonMismatch, CountErr: err}
		}
		if n >= c.maxAttempts {
			return Proof{}, &InvalidError{Reason: ReasonExhausted}
		}
		return Proof{}, &InvalidError{Reason: ReasonMismatch}
	}
	return Proof{id: rec.ID, Purpose: purpose, Subject: subject, Payload: rec.Payload}, nil
}

// Consume 一次性消费; 并发下只有一方成功, 其余得到 ErrAlreadyConsumed。
func (c *Codes) Consume(ctx context.Context, p Proof) error {
	if !p.valid() {
		return ErrInvalidProof
	}
	ok, err := c.store.ConsumeCode(ctx, p.id, c.now())
	if err != nil {
		return fmt.Errorf("%w: 消费: %w", ErrStore, err)
	}
	if !ok {
		return ErrAlreadyConsumed
	}
	return nil
}
