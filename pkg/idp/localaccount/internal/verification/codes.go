package verification

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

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

// Verify 校验一个码; 通过时交出凭据, 此时不消费: 调用方在业务写入之前用 Consume 认领, 认领成功才写
// (并发拿同一个码的请求只有一方认领得到)。
//
// 先占名额、后比对: 找到这一行之后先给它原子地计一次, 按返回的值判是否已到上限 (到了就不比对); 跨重发的累计同样
// 先计一次再判。「先读出试了几次、比对、不对才计」会让同一时刻到达的一批猜测都读到同一个旧值、全部被比对。
// 「根本没有」(这个用途与主体下没有待用的码) 与已过期的不计次。按行的计次存不进去时不比对 (存储错误):
// 6 位的码不计次就等于不限次。
func (c *Codes) Verify(ctx context.Context, purpose, subject, code string) (Proof, error) {
	code = c.canonical(code)
	if code == "" {
		return Proof{}, &InvalidError{Reason: ReasonNotFound}
	}
	now := c.o.Now()
	rec, hash, found, err := c.o.Store.FindPendingCode(ctx, purpose, subject)
	if err != nil {
		return Proof{}, fmt.Errorf("%w: 查询: %w", ErrStore, err)
	}
	switch {
	case !found:
		return Proof{}, &InvalidError{Reason: ReasonNotFound}
	case !now.Before(rec.ExpiresAt):
		return Proof{}, &InvalidError{Reason: ReasonExpired}
	}
	n, err := c.o.Store.BumpCodeAttempts(ctx, rec.ID)
	if err != nil {
		return Proof{}, fmt.Errorf("%w: 计次: %w", ErrStore, err)
	}
	if n > c.o.MaxAttempts {
		return Proof{}, &InvalidError{Reason: ReasonExhausted}
	}
	total, countErr := c.bumpCumulative(ctx, purpose, subject, now)
	if countErr == nil && c.o.Failures != nil && total > c.o.FailureLimit {
		return Proof{}, &InvalidError{Reason: ReasonExhausted}
	}
	if !c.matches(hash, purpose, subject, code) {
		ie := &InvalidError{Reason: ReasonMismatch, CountErr: countErr}
		if n >= c.o.MaxAttempts || (countErr == nil && c.o.Failures != nil && total >= c.o.FailureLimit) {
			ie.Reason = ReasonExhausted
		}
		return Proof{}, ie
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

// bumpCumulative 给这个 (用途, 主体) 的跨重发累计先计一次 (窗口从第一次失败起; 过了窗口先清零), 返回计之后的值。
// 计数存储出错时 fail-open (仍有按行的上限兜着), 错误带出去给门面留痕。
func (c *Codes) bumpCumulative(ctx context.Context, purpose, subject string, now time.Time) (int, error) {
	if c.o.Failures == nil {
		return 0, nil
	}
	key := FailureKey(purpose, subject)
	var errs error
	if n, firstAt, err := c.o.Failures.PeekFailures(ctx, key); err != nil {
		errs = err
	} else if n > 0 && now.Sub(firstAt) >= c.o.FailureWindow {
		errs = c.o.Failures.ResetFailures(ctx, key)
	}
	total, err := c.o.Failures.BumpFailures(ctx, key, now)
	if err != nil {
		return 0, errors.Join(errs, err)
	}
	return total, errs
}

// Consume 认领 (一次性消费): 业务写入之前调, 成功才写。并发下只有一方成功, 其余得到 ErrAlreadyConsumed。
// 成功之后清零这个 (用途, 主体) 的跨重发累计; 清零失败只经返回的 resetErr 带出 (认领已经成立)。
func (c *Codes) Consume(ctx context.Context, p Proof) (resetErr error, err error) {
	if !p.valid() {
		return nil, ErrInvalidProof
	}
	ok, err := c.o.Store.ConsumeCode(ctx, p.id, c.o.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: 消费: %w", ErrStore, err)
	}
	if !ok {
		return nil, ErrAlreadyConsumed
	}
	if c.o.Failures != nil {
		resetErr = c.o.Failures.ResetFailures(ctx, FailureKey(p.Purpose, p.Subject))
	}
	return resetErr, nil
}
