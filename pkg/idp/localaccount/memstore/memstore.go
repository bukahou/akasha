// Package memstore 本地账号模块短期状态的内存实现: 只适合单副本与测试。
//
// 多副本下它是错的且没有症状: 每个副本各有一份计数, 有效阈值变成配置值乘以副本数; 会话与码只在一个副本里有效。
// 时间一律截到整秒, 与真实存储的精度相同 (亚秒精度的替身会掩盖「同一秒」这类只在真实存储上出现的缺陷)。
// 键是逐字节比较的: 用户表按不分大小写的排序规则比较登录名时, 这里 Alice 与 alice 是两个计数 ——
// 生产要用与用户表同一排序规则的存储。
//
// 条目上限与淘汰规则在下一版加入; 现在的版本不设上限。
package memstore

import "time"

// Option 构造的可选项。
type Option func(*options)

type options struct {
	now func() time.Time
}

// WithClock 换时钟 (测试用)。
func WithClock(now func() time.Time) Option { return func(o *options) { o.now = now } }

func build(opts []Option) options {
	o := options{now: time.Now}
	for _, f := range opts {
		f(&o)
	}
	return o
}

func sec(t time.Time) time.Time { return t.Truncate(time.Second) }
