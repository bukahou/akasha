// Package memstore 本地账号模块短期状态的内存实现: 只适合单副本与测试。
//
// 多副本下它是错的且没有症状: 每个副本各有一份计数, 有效阈值变成配置值乘以副本数; 会话与码只在一个副本里有效。
// 时间一律截到整秒, 与真实存储的精度相同 (亚秒精度的替身会掩盖「同一秒」这类只在真实存储上出现的缺陷)。
// 键是逐字节比较的: 用户表按不分大小写的排序规则比较登录名时, 这里 Alice 与 alice 是两个计数 ——
// 生产要用与用户表同一排序规则的存储。
//
// # 条目上限
//
// 键是攻击方随便提交的字符串 (登录名、地址), 不设上限就是内存炸弹。每个实现都有上限 (默认 DefaultMaxEntries,
// WithMaxEntries 改; 计数按维度各自一份上限, 灌满登录名这一维挤不掉发码与码的累计失败)。满了再来新键时先清掉
// 已经不起作用的条目, 还满就挤掉一条:
//
//   - 计数 (登录的两维): 先清已衰减完的; 再挤最早失败、且没被锁的; 都锁着才挤最早解锁的 —— 攻击方不能靠灌新键
//     把别人的锁挤掉。判「锁着」用的规则由 WithThrottleRules 给 (默认 localaccount.DefaultThrottleRules), 要与门面的
//     Policy.Login 一致: 门面的门槛更低时, 这里会把门面眼里已锁着的计数当成没锁。
//     挤得掉的是还没到门槛的计数: 灌新键能把一个错了几次、还没锁的账号的计数挤掉 (它从 0 重新计起)。满了之后每个新键
//     都在这一个实例的锁里把条目扫一遍 (与条目数成正比), 灌键时正常请求跟着排队。单副本与测试的定位下接受。
//   - 计数 (发码、码的累计失败: 固定窗口, 不在退避规则里): 挤最早失败的。
//   - 码: 先清已过期、已用过的; 再挤最早过期的。
//   - 流程: 先清已过期的; 再挤最早过期的。
//   - 会话: 先清已过期的; 再挤已吊销的里最早过期的; 再挤最早过期的 (被挤掉的人要重新登录)。
//   - 纪元: 挤最早的纪元 (最可能已经挡不住任何还没过期的令牌); 全站纪元 (空键) 不挤。
//
// 每次淘汰发一个 store.evicted 事件 (WithEvents; Count = 条数, Reason = 哪种存储 (counters、codes、flows、sessions、epochs), Dimension = 计数的维; 不带键)。
package memstore

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// DefaultMaxEntries 每个内存实现默认的条目上限 (计数是每一维各自的上限)。
const DefaultMaxEntries = 10000

// Option 构造的可选项。
type Option func(*options)

type options struct {
	now        func() time.Time
	maxEntries int
	events     audit.Observer
	rules      localaccount.ThrottleRules
}

// WithClock 换时钟 (测试用)。
func WithClock(now func() time.Time) Option { return func(o *options) { o.now = now } }

// WithMaxEntries 条目上限。n 小于 1 是编程错误, 构造时 panic (不设上限的内存实现就是内存炸弹, 不提供这种取值)。
func WithMaxEntries(n int) Option {
	if n < 1 {
		panic("memstore: 条目上限必须至少是 1")
	}
	return func(o *options) { o.maxEntries = n }
}

// WithEvents 淘汰时发 store.evicted 事件给 o (同步调; nil = 不通知)。
func WithEvents(o audit.Observer) Option { return func(opts *options) { opts.events = o } }

// WithThrottleRules 计数判「锁着」用的规则 (只对 NewCounters 有意义): 传门面的 Accounts.ThrottleRules()
// 或按同一份 Policy.Login 写的值。默认 localaccount.DefaultThrottleRules()。
func WithThrottleRules(r localaccount.ThrottleRules) Option { return func(o *options) { o.rules = r } }

func build(opts []Option) options {
	o := options{now: time.Now, maxEntries: DefaultMaxEntries}
	for _, f := range opts {
		f(&o)
	}
	if o.rules == (localaccount.ThrottleRules{}) {
		o.rules = localaccount.DefaultThrottleRules()
	}
	return o
}

// reportEvicted 发一个淘汰事件 (n 为 0 时不发)。
func (o options) reportEvicted(ctx context.Context, n int, store string, dim localaccount.CounterDimension) {
	if n == 0 {
		return
	}
	audit.Notify(ctx, nil, o.events, audit.Event{Kind: audit.StoreEvicted, Count: n, Reason: store, Dimension: string(dim)})
}

func sec(t time.Time) time.Time { return t.Truncate(time.Second) }
