package attempts

import (
	"context"
	"errors"
	"time"
)

// Window 固定窗口的限量: Window 内最多 Limit 次, 相邻两次至少隔 Cooldown (0 = 不要求)。
type Window struct {
	Limit    int
	Window   time.Duration
	Cooldown time.Duration
}

// SendLimits 发码的限量。发码是外部成本 (发信配额、对任意地址的骚扰), 拒绝要早于任何写入。
// Limit 为 0 的窗口不生效。
type SendLimits struct {
	// PerAddress 同一 (用途, 地址)。
	PerAddress Window
	// PerAddressDaily 同一地址所有用途合计。
	PerAddressDaily Window
	// PerSource 同一来源。
	PerSource Window
	// Global 全站合计: 换着地址、换着来源发时, 前几维都拦不住, 这一维兜住发信配额。
	Global Window
}

// DefaultSendLimits 地址: 同一用途 10 分钟 3 次且间隔 60 秒, 所有用途合计每天 10 次;
// 来源每小时 20 次; 全站每小时 1000 次。
func DefaultSendLimits() SendLimits {
	return SendLimits{
		PerAddress:      Window{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second},
		PerAddressDaily: Window{Limit: 10, Window: 24 * time.Hour},
		PerSource:       Window{Limit: 20, Window: time.Hour},
		Global:          Window{Limit: 1000, Window: time.Hour},
	}
}

// Validate 每个窗口: Limit 为 0 (不生效) 或为正且时长为正。
func (l SendLimits) Validate() error {
	for _, w := range []Window{l.PerAddress, l.PerAddressDaily, l.PerSource, l.Global} {
		if w.Limit < 0 || (w.Limit > 0 && w.Window <= 0) || w.Cooldown < 0 {
			return errBadWindow
		}
	}
	return nil
}

var errBadWindow = errors.New("限量窗口的次数不得为负, 生效的窗口时长必须为正")

// SendKeyAddress 地址维度的键 (持久格式: 已有存储里的行按它找)。
func SendKeyAddress(purpose, address string) string { return "send:" + purpose + ":" + address }

// SendKeySource 来源维度的键 (持久格式)。
func SendKeySource(source string) string { return "send:ip:" + source }

// SendKeyAddressDaily 地址每天合计的键。
func SendKeyAddressDaily(address string) string { return "send:day:" + address }

// SendKeyGlobal 全站合计的键。
const SendKeyGlobal = "send:global"

// SendDecision 一次发码限量的结论。
type SendDecision struct {
	// Allowed 放行 (并已计一次)。
	Allowed bool
	// Dimension 被拒时是哪一维。
	Dimension Dimension
	// RetryAfter 被拒时这一维还要等多久 (冷却或窗口剩下的时间)。
	RetryAfter time.Duration
	// SourceSkipped 来源是空串, 来源维度没有计 (门面留痕)。
	SourceSkipped bool
	// StoreErrs 计数存储出错的维度: 那一维没有生效、已放行 (fail-open, 门面留痕)。
	StoreErrs map[Dimension]error
}

// AllowSend 判定这次发码是否放行; 放行即计数 (「允许并记一次」, 不是纯查询)。
//
// 计数存储不可用时放行: fail-closed 等于「计数表抖动 = 没人能注册」, 放行期间的代价由发信侧的配额兜住。
// 来源是空串时只做地址维度: 不能拿空串当键计数, 那会让所有来源不明的请求共用一个桶, 一个人就能把所有人锁掉。
//
// 各维按 地址 → 地址每天 → 来源 → 全站 的顺序检查, 前一维拒绝时后面的不再计数。
func AllowSend(ctx context.Context, store Store, limits SendLimits, purpose, address, source string, now time.Time) SendDecision {
	d := SendDecision{Allowed: true}
	type step struct {
		dim Dimension
		key string
		w   Window
	}
	steps := []step{
		{DimSendAddress, SendKeyAddress(purpose, address), limits.PerAddress},
		{DimSendAddress, SendKeyAddressDaily(address), limits.PerAddressDaily},
	}
	if source == "" {
		d.SourceSkipped = true
	} else {
		steps = append(steps, step{DimSendSource, SendKeySource(source), limits.PerSource})
	}
	steps = append(steps, step{DimSendGlobal, SendKeyGlobal, limits.Global})
	for _, s := range steps {
		if s.w.Limit == 0 {
			continue
		}
		wait, err := checkWindow(ctx, store, s.dim, s.key, s.w, now)
		if err != nil {
			d.storeErr(s.dim, err)
			continue
		}
		if wait > 0 {
			return SendDecision{Dimension: s.dim, RetryAfter: wait, SourceSkipped: d.SourceSkipped, StoreErrs: d.StoreErrs}
		}
	}
	return d
}

func (d *SendDecision) storeErr(dim Dimension, err error) {
	if d.StoreErrs == nil {
		d.StoreErrs = map[Dimension]error{}
	}
	d.StoreErrs[dim] = err
}

// checkWindow 固定窗口: 窗口过期 → 清零重计; 冷却期内或已达上限 → 拒绝 (返回还要等多久, 至少 1 秒);
// 否则计一次并返回 0。「查 → 清 → 增」不是一个原子操作, 多副本下可能多放过几次 (已知的近似)。
func checkWindow(ctx context.Context, store Store, dim Dimension, key string, w Window, now time.Time) (time.Duration, error) {
	st, err := store.PeekCounter(ctx, dim, key)
	if err != nil {
		return 0, err
	}
	if st.Count > 0 && !st.FirstFailAt.IsZero() && now.Sub(st.FirstFailAt) >= w.Window {
		if err := store.ResetCounter(ctx, dim, key); err != nil {
			return 0, err
		}
		st = State{}
	}
	if st.Count > 0 && w.Cooldown > 0 && now.Sub(st.LastFailAt) < w.Cooldown {
		return max(st.LastFailAt.Add(w.Cooldown).Sub(now), time.Second), nil
	}
	if st.Count >= w.Limit {
		return max(st.FirstFailAt.Add(w.Window).Sub(now), time.Second), nil
	}
	if _, err := store.BumpCounter(ctx, dim, key, now); err != nil {
		return 0, err
	}
	return 0, nil
}
