package attempts

import (
	"context"
	"strconv"
	"time"
)

// 固定窗口的计数, 不清零。窗口从一个键第一次计数起一段接一段地排: 第 k 段从 FirstFailAt + k×Window 起。
// 第 0 段计在键本身 (持久格式), 之后各段计在带段起点的键上 (WindowKey); 键本身每次照样自增, 只用来定各段的起点、
// 记「最近一次是什么时候」(冷却按它算)。
//
// 不清零是为了并发: 「读到过了窗口 → 清零 → 计一次」不是一个原子操作, 窗口刚过时同时到达的一批会互相清掉对方的计数,
// 每一个都以为自己是新窗口的第一次。按段换键之后, 每一次都只是原子自增, 判定按自增之后的值。
// 过了窗口的段不再有人读, 由 Purge 按最近一次计数清掉。这些计数都不衰减 (Decay 的零值): 状态里的 DecayFrom 就是
// 最近一次计数的时刻。

// WindowKey 第 k 段 (k ≥ 1) 的键: 原键 + NUL + "w" + 段起点的 Unix 秒。地址、来源、登录名里都没有 NUL,
// 与原键的空间分开。
func WindowKey(key string, start time.Time) string {
	return key + "\x00w" + strconv.FormatInt(start.Unix(), 10)
}

// windowStart now 落在第几段、那一段的起点。now 早于 first (副本之间的时钟差) 或 first 是零值时算第 0 段。
func windowStart(first time.Time, w time.Duration, now time.Time) (time.Time, int64) {
	if first.IsZero() || w <= 0 || now.Sub(first) < w {
		return first, 0
	}
	k := int64(now.Sub(first) / w)
	return first.Add(time.Duration(k) * w), k
}

// WindowCount 一个固定窗口此刻的计数。
type WindowCount struct {
	// Anchor 键本身的状态 (BumpInWindow 交回的是这一次自增之后的)
	Anchor State
	// Count 当前这一段里的次数 (BumpInWindow 交回的含这一次)
	Count int
	// Start 当前这一段的起点 (Count 为 0 时无意义)
	Start time.Time
}

// PeekInWindow 只读: 当前这一段里已有几次。
func PeekInWindow(ctx context.Context, store Store, dim Dimension, key string, w time.Duration, now time.Time) (WindowCount, error) {
	anchor, err := store.PeekCounter(ctx, dim, key)
	if err != nil || anchor.Count == 0 {
		return WindowCount{Anchor: anchor}, err
	}
	start, k := windowStart(anchor.FirstFailAt, w, now)
	if k == 0 {
		return WindowCount{Anchor: anchor, Count: anchor.Count, Start: start}, nil
	}
	seg, err := store.PeekCounter(ctx, dim, WindowKey(key, start))
	if err != nil {
		return WindowCount{Anchor: anchor}, err
	}
	return WindowCount{Anchor: anchor, Count: seg.Count, Start: start}, nil
}

// BumpInWindow 计一次, 交回自增之后的值: 键本身先自增 (定出各段的起点), now 落在第 0 段之后时再给那一段的键自增。
// 两次自增各自原子, 并发的请求在同一段里各自拿到不同的值。
func BumpInWindow(ctx context.Context, store Store, dim Dimension, key string, w time.Duration, now time.Time) (WindowCount, error) {
	anchor, err := store.BumpCounter(ctx, dim, key, now, Decay{})
	if err != nil {
		return WindowCount{}, err
	}
	return bumpSegment(ctx, store, dim, key, w, now, anchor)
}

// bumpSegment 键本身已经计过这一次 (anchor 是计之后的状态): now 落在第 0 段时就是它, 否则再给那一段的键计一次。
func bumpSegment(ctx context.Context, store Store, dim Dimension, key string, w time.Duration, now time.Time, anchor State) (WindowCount, error) {
	start, k := windowStart(anchor.FirstFailAt, w, now)
	if k == 0 {
		return WindowCount{Anchor: anchor, Count: anchor.Count, Start: start}, nil
	}
	seg, err := store.BumpCounter(ctx, dim, WindowKey(key, start), now, Decay{})
	if err != nil {
		return WindowCount{Anchor: anchor}, err
	}
	return WindowCount{Anchor: anchor, Count: seg.Count, Start: start}, nil
}
