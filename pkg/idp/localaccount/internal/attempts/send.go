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
	// OwnDaily 这一种用途每天合计的单独算一份 (上限相同), 不与别的用途合计。
	OwnDaily bool
	// PerAccountDaily 同一个账号每天合计, 不论提交的是什么地址; AccountKey 为空时不生效 (调用方认得出是谁时才给)。
	PerAccountDaily Window
	AccountKey      string
	// PerSource 同一来源。
	PerSource Window
	// Global 全站合计: 换着地址、换着来源发时, 前几维都拦不住, 这一维兜住发信配额。
	Global Window
}

// DefaultSendLimits 地址: 同一用途 10 分钟 3 次且间隔 60 秒, 所有用途合计每天 10 次; 账号每天合计 20 次;
// 来源每小时 20 次; 全站每小时 1000 次。
func DefaultSendLimits() SendLimits {
	return SendLimits{
		PerAddress:      Window{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second},
		PerAddressDaily: Window{Limit: 10, Window: 24 * time.Hour},
		PerAccountDaily: Window{Limit: 20, Window: 24 * time.Hour},
		PerSource:       Window{Limit: 20, Window: time.Hour},
		Global:          Window{Limit: 1000, Window: time.Hour},
	}
}

// Validate 每个窗口: Limit 为 0 (不生效) 或为正且时长为正。
func (l SendLimits) Validate() error {
	for _, w := range []Window{l.PerAddress, l.PerAddressDaily, l.PerAccountDaily, l.PerSource, l.Global} {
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

// SendKeyAddressOwnDaily 单独算每天合计的用途 (SendLimits.OwnDaily) 的键。不写成 send:day:<用途>:<地址>: 地址里可以有冒号, 那样
// 「<用途>:某地址」这样的一个地址就用得掉别人的名额。
func SendKeyAddressOwnDaily(purpose, address string) string {
	return "send:" + purpose + "_day:" + address
}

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

// AllowSend 判定这次发码是否放行; 放行即计数 (「允许并记一次」, 不是纯查询)。读到已超限或在冷却期内的不计;
// 读完之后才被别的请求挤超了的那一次已经计上 (只发生在同时到达的一批里)。
//
// 计数存储不可用时放行: fail-closed 等于「计数表抖动 = 没人能注册」, 放行期间的代价由发信侧的配额兜住。
// 来源是空串时只做地址维度: 不能拿空串当键计数, 那会让所有来源不明的请求共用一个桶, 一个人就能把所有人锁掉。
//
// 各维按 地址 → 地址每天 → 账号每天 → 来源 → 全站 的顺序检查, 前一维拒绝时后面的不再计数。账号每天也算地址这一维 (对外说不出是哪一份)。
func AllowSend(ctx context.Context, store Store, limits SendLimits, purpose, address, source string, now time.Time) SendDecision {
	d := SendDecision{Allowed: true}
	type step struct {
		dim Dimension
		key string
		w   Window
	}
	daily := SendKeyAddressDaily(address)
	if limits.OwnDaily {
		daily = SendKeyAddressOwnDaily(purpose, address)
	}
	steps := []step{
		{DimSendAddress, SendKeyAddress(purpose, address), limits.PerAddress},
		{DimSendAddress, daily, limits.PerAddressDaily},
	}
	if limits.AccountKey != "" {
		steps = append(steps, step{DimSendAddress, SendKeyAddressOwnDaily(purpose, limits.AccountKey), limits.PerAccountDaily})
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

// checkWindow 一维发码限量: 先读, 已在冷却期内或这一段已达上限的直接拒绝 (不计数: 冷却期内重点几次不占名额、
// 不把冷却往后推); 否则计一次, 按计之后的值判 —— 同一时刻到达的一批都读到同一个旧值, 只按读到的值判会全部放行。
// 冷却: 读与这次计数之间别的请求计上过, 它们与这一次几乎同时, 这一次按冷却期内拒绝。窗口按段排、不清零 (见 window.go)。
// 拒绝时返回还要等多久 (至少 1 秒); 放行返回 0。
func checkWindow(ctx context.Context, store Store, dim Dimension, key string, w Window, now time.Time) (time.Duration, error) {
	pre, err := PeekInWindow(ctx, store, dim, key, w.Window, now)
	if err != nil {
		return 0, err
	}
	// 不衰减的计数: DecayFrom 就是最近一次计数的时刻
	if w.Cooldown > 0 && pre.Anchor.Count > 0 && now.Sub(pre.Anchor.DecayFrom) < w.Cooldown {
		return max(pre.Anchor.DecayFrom.Add(w.Cooldown).Sub(now), time.Second), nil
	}
	if pre.Count >= w.Limit {
		return max(pre.Start.Add(w.Window).Sub(now), time.Second), nil
	}
	anchor, err := store.BumpCounter(ctx, dim, key, now, Decay{})
	if err != nil {
		return 0, err
	}
	// 冷却按键本身的计数判; 输了的不再给这一段计数: 否则这一段的名额先被它们占掉, 赢了冷却的那一次反而可能超了上限,
	// 一个都发不出去。
	if w.Cooldown > 0 && countedBetween(pre.Anchor, anchor) > 0 {
		return max(w.Cooldown, time.Second), nil
	}
	post, err := bumpSegment(ctx, store, dim, key, w.Window, now, anchor)
	if err != nil {
		return 0, err
	}
	if post.Count > w.Limit {
		return max(post.Start.Add(w.Window).Sub(now), time.Second), nil
	}
	return 0, nil
}

// countedBetween 读 (pre) 与这一次自增 (post) 之间别的请求计上的次数。读之后这个键被清掉过、重新计起 (起点变了,
// 或次数没有比读到的多) 时, 新历史里除这一次以外的都算。
func countedBetween(pre, post State) int {
	if pre.Count > 0 && post.FirstFailAt.Equal(pre.FirstFailAt) && post.Count > pre.Count {
		return post.Count - 1 - pre.Count
	}
	return post.Count - 1
}
