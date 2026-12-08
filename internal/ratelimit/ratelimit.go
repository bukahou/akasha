// Package ratelimit 按键限流 (令牌桶)。
//
// key 的含义由调用方定: 来源地址、client_id 等。本包只管"这个 key 现在还有没有配额"。
//
// # 多实例
//
// 现有实现 Memory 只在本进程内记账: 部署多个实例时各算各的, 整体放行量是单实例阈值
// 乘以实例数 (请求落到哪个实例由负载均衡决定)。要跨实例共享, 另写一个实现 Limiter 的
// 类型 (例如放在 Redis), 调用方不用改。
package ratelimit

import (
	"context"
	"errors"
	"math"
	"strconv"
	"time"
)

// Limiter 按 key 限流。
type Limiter interface {
	// Take 为 key 占一个配额。占到了 Allowed 为 true; 占不到时 RetryAfter 是建议的
	// 等待时长 (大于 0)。
	Take(ctx context.Context, key string) Decision
}

// Decision 一次 Take 的结果。
type Decision struct {
	Allowed bool
	// RetryAfter 没占到时, 至少等这么久再来才可能占到
	RetryAfter time.Duration
}

// Rule 一个令牌桶: 平均每秒放行 Rate 个, 最多攒 Burst 个 (短时间内一次能用掉的上限)。
type Rule struct {
	Rate  float64
	Burst int
}

var (
	errRateNotPositive  = errors.New("每秒放行数必须是大于 0 的有限数")
	errBurstNotPositive = errors.New("突发上限必须至少为 1")
)

// Validate 规则能不能用: 每秒放行数大于 0, 突发上限至少为 1。
// 想不限流就整体关掉, 不用 0 表示"不限" —— 0 在这里只会是写错了。
func (r Rule) Validate() error {
	if !(r.Rate > 0) || math.IsInf(r.Rate, 0) {
		return errRateNotPositive
	}
	if r.Burst < 1 {
		return errBurstNotPositive
	}
	return nil
}

// refillTime 桶从空到满所需的时长: 这么久没来的 key 与新 key 完全等价。
func (r Rule) refillTime() time.Duration {
	d := time.Duration(float64(r.Burst) / r.Rate * float64(time.Second))
	if d < time.Second {
		return time.Second
	}
	return d
}

// RetryAfterHeader Retry-After 头的值 (RFC 9110 §10.2.3): 整秒数, 向上取整, 至少 1。
func RetryAfterHeader(d time.Duration) string {
	secs := int64(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return strconv.FormatInt(secs, 10)
}
