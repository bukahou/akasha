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
