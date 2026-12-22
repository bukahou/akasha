package verification

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"
)

// Codes 码的签发、校验与消费。
type Codes struct {
	o      Options
	decoys *decoyRows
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
	case o.TTL <= 0:
		return nil, fmt.Errorf("%w: 有效期必须为正", ErrConfig)
	case o.MaxAttempts < 0 || o.MaxAttempts == 0 && o.Format == FormatDigits:
		return nil, fmt.Errorf("%w: 尝试上限必须为正 (只有设定码与链接可以不限)", ErrConfig)
	case o.Failures != nil && o.FailureLimit <= 0:
		return nil, fmt.Errorf("%w: 跨重发累计的失败上限必须为正", ErrConfig)
	case o.Format != FormatDigits && o.Format != FormatSetup && o.Format != FormatLink:
		return nil, fmt.Errorf("%w: 未知的码格式", ErrConfig)
	case o.Now == nil:
		return nil, fmt.Errorf("%w: 没有时钟", ErrConfig)
	}
	for _, k := range o.Previous {
		if len(k) < minKeyBytes {
			return nil, fmt.Errorf("%w: 旧的 HMAC 密钥至少 %d 字节", ErrConfig, minKeyBytes)
		}
	}
	decoys, err := newDecoyRows()
	if err != nil {
		return nil, err
	}
	return &Codes{o: o, decoys: decoys}, nil
}

// Issue 生成一个码并写入, 返回明文码 (只交给投递或交回调用方)。签发只用当前密钥。
func (c *Codes) Issue(ctx context.Context, purpose, subject, payload string) (string, error) {
	code, err := c.generate()
	if err != nil {
		return "", err
	}
	if err := c.write(ctx, purpose, subject, payload, code); err != nil {
		return "", err
	}
	return code, nil
}

func (c *Codes) write(ctx context.Context, purpose, subject, payload, code string) error {
	rec := Record{Purpose: purpose, Subject: subject, Payload: payload, ExpiresAt: c.o.Now().Add(c.o.TTL)}
	if _, err := c.o.Store.IssueCode(ctx, rec, Hash(c.o.Current, purpose, subject, code)); err != nil {
		return fmt.Errorf("%w: 写入: %w", ErrStore, err)
	}
	return nil
}

// Pending 这个 (用途, 主体) 此刻有没有待用的码 (没过期的)。只读, 不计次。
func (c *Codes) Pending(ctx context.Context, purpose, subject string) (bool, error) {
	rec, _, found, err := c.o.Store.FindPendingCode(ctx, purpose, subject)
	if err != nil {
		return false, fmt.Errorf("%w: 查询: %w", ErrStore, err)
	}
	return found && c.o.Now().Before(rec.ExpiresAt), nil
}

// FailureKey 跨重发累计失败的键 (用途 + 主体)。
func FailureKey(purpose, subject string) string { return "code:" + purpose + ":" + subject }

// Verify 校验一个码; 通过时交出凭据, 此时不消费: 调用方在业务写入之前用 Consume 认领, 认领成功才写
// (并发拿同一个码的请求只有一方认领得到)。
//
// 先占名额、后比对: 找到这一行之后先给它原子地计一次, 按返回的值判是否已到上限 (到了就不比对); 跨重发的累计同样
// 先计一次再判。「先读出试了几次、比对、不对才计」会让同一时刻到达的一批猜测都读到同一个旧值、全部被比对。
// 按行的计次存不进去时不比对 (存储错误): 6 位的码不计次就等于不限次。不限次的码 (Options.MaxAttempts 为 0) 不按行计。
//
// 「根本没有」(这个用途与主体下没有待用的码)、已过期与已到上限的, 该计的那几次记在占位的行与键上 (见 decoy.go):
// 不论是哪一种, 存储往返的次数都相同。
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
	var refused Reason // 不比对就拒绝的原因; 0 = 要比对
	switch {
	case !found:
		refused = ReasonNotFound
	case !now.Before(rec.ExpiresAt):
		refused = ReasonExpired
	}
	attempt := 0
	if c.o.MaxAttempts > 0 {
		if refused == 0 {
			attempt, err = c.o.Store.BumpCodeAttempts(ctx, rec.ID)
		} else {
			err = c.bumpDecoy(ctx, purpose, subject)
		}
		if err != nil {
			return Proof{}, fmt.Errorf("%w: 计次: %w", ErrStore, err)
		}
		if attempt > c.o.MaxAttempts {
			refused = ReasonExhausted
		}
	}
	failures := FailureKey(purpose, subject)
	if refused != 0 {
		failures = decoyFailureKey(purpose, subject)
	}
	total, countErr := c.bumpCumulative(ctx, failures, now)
	if refused != 0 {
		return Proof{}, &InvalidError{Reason: refused, CountErr: countErr}
	}
	if countErr == nil && c.o.Failures != nil && total > c.o.FailureLimit {
		return Proof{}, &InvalidError{Reason: ReasonExhausted}
	}
	if !c.matches(hash, purpose, subject, code) {
		ie := &InvalidError{Reason: ReasonMismatch, CountErr: countErr}
		if c.o.MaxAttempts > 0 && attempt >= c.o.MaxAttempts || (countErr == nil && c.o.Failures != nil && total >= c.o.FailureLimit) {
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

// bumpCumulative 给跨重发累计的键先计一次, 返回计之后、当前窗口内的值。
// 计数存储出错时 fail-open (仍有按行的上限兜着), 错误带出去给门面留痕。
func (c *Codes) bumpCumulative(ctx context.Context, key string, now time.Time) (int, error) {
	if c.o.Failures == nil {
		return 0, nil
	}
	return c.o.Failures.BumpFailures(ctx, key, now)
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
