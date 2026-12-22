package localaccount

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
)

// codeFailureCounter 码校验失败的跨重发累计, 记在计数存储的 CounterCodeFailures 维度。固定窗口 (Codes.FailureWindow),
// 一段接一段地排、不清零 (attempts.BumpInWindow): 窗口刚过时并发的猜码不会互相清掉对方的计数。
//
// 每次都是两次写: 落在第一段时只要写键本身, 另往占位的键补一次 —— 头一次错码在一天以前的账号, 往返不比别人多。
type codeFailureCounter struct {
	store  CounterStore
	window time.Duration
}

func (c codeFailureCounter) BumpFailures(ctx context.Context, key string, now time.Time) (int, error) {
	w, err := attempts.BumpInWindow(ctx, c.store, CounterCodeFailures, key, c.window, now)
	if err != nil || !w.Start.Equal(w.Anchor.FirstFailAt) {
		return w.Count, err
	}
	_, err = c.store.BumpCounter(ctx, CounterCodeFailures, paddingCounterKey(key), now, CounterDecay{})
	return w.Count, err
}

// paddingCounterKey 补那一次写用的占位键: 固定的十几个 (NUL 开头), 占不满有条目上限的存储。
func paddingCounterKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "\x00pad:" + strconv.Itoa(int(sum[0])%16)
}

func (c codeFailureCounter) ResetFailures(ctx context.Context, key string) error {
	return c.store.ResetCounter(ctx, CounterCodeFailures, key)
}

// MaxCounterKeyBytes 交给计数存储的键最长多少字节。键里有提交上来的原文 (登录名、地址可以很长): 更长的由门面换成摘要
// 再交给存储 (BoundCounterKey), 存储的键列宽度与内存都有上限, 各后端对同一个原文用的是同一个键。
const MaxCounterKeyBytes = 255

// BoundCounterKey 计数键交给存储时的样子: 不超过 MaxCounterKeyBytes 的原样; 更长的换成 "\x00sha256:" + 原文 SHA-256 的
// 十六进制 (同一个原文总是同一个摘要, 照样按原文分桶; 以 NUL 开头, 与正常的登录名、地址分开)。门面已经这样做了;
// 存储实现给自己的直接调用方兜底时用同一个函数。
func BoundCounterKey(key string) string {
	if len(key) <= MaxCounterKeyBytes {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return "\x00sha256:" + hex.EncodeToString(sum[:])
}

// boundedCounters 门面套在配置的计数存储外面的一层: 键先过 BoundCounterKey。
type boundedCounters struct{ CounterStore }

func boundCounters(s CounterStore) CounterStore {
	if s == nil {
		return nil
	}
	return boundedCounters{s}
}

func (b boundedCounters) PeekCounter(ctx context.Context, dim CounterDimension, key string) (CounterState, error) {
	return b.CounterStore.PeekCounter(ctx, dim, BoundCounterKey(key))
}

func (b boundedCounters) BumpCounter(ctx context.Context, dim CounterDimension, key string, now time.Time, decay CounterDecay) (CounterState, error) {
	return b.CounterStore.BumpCounter(ctx, dim, BoundCounterKey(key), now, decay)
}

func (b boundedCounters) ResetCounter(ctx context.Context, dim CounterDimension, key string) error {
	return b.CounterStore.ResetCounter(ctx, dim, BoundCounterKey(key))
}
