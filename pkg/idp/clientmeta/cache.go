package clientmeta

import (
	"container/list"
	"time"
)

// 缓存的时长与容量。
const (
	// minCacheFor 文档至少缓存这么久, 哪怕响应头说不缓存 (§6.2 允许设下限):
	// 同一个客户端一次授权要查好几次 (授权请求、登录页、同意页、签码), 不能每次都去取
	minCacheFor = 5 * time.Minute
	// defaultCacheFor 响应头没说缓存多久时
	defaultCacheFor = time.Hour
	// maxCacheFor 不管响应头怎么说, 最多缓存这么久 (§6.2 应当设上限): 对方改了文档 (换了回调、
	// 下线了客户端), 最晚这么久之后生效
	maxCacheFor = 24 * time.Hour
	// staleFor 文档过期之后, 再取时遇到暂时性的失败 (网络、对方 5xx), 还可以接着用旧的多久
	// (§6.1: 暂时性的失败不应当让此前确认过的文档作废)
	staleFor = 24 * time.Hour
	// failureFor 取失败的网址记多久: 这期间同一个网址不再去取, 直接按失败处理 ——
	// 防止同一个坏网址被反复拿来让本服务往外发请求。只记「这次失败了」, 不当文档用 (§6.2)
	failureFor = time.Minute

	// maxCachedDocuments、maxCachedFailures 两张表各自的容量: 满了丢掉最久没用的。
	// 编出来的网址 (落在可信前缀下、但对方没有这份文档) 只会进失败表, 撑不大文档表
	maxCachedDocuments = 1000
	maxCachedFailures  = 1000
)

// clampCacheFor 套上下限。hasHeader 为 false (响应头没说) 时用 defaultCacheFor。
func clampCacheFor(d time.Duration, hasHeader bool) time.Duration {
	if !hasHeader {
		d = defaultCacheFor
	}
	return min(max(d, minCacheFor), maxCacheFor)
}

// lru 有容量上限的表, 满了丢最久没用的; 每项带一个到期时刻, 过期的在读到时删掉。
// 不自己加锁, 由使用方 (Directory) 加。
type lru[V any] struct {
	max   int
	items map[string]*list.Element
	order *list.List // 最近用过的在前
}

type lruItem[V any] struct {
	key   string
	value V
	until time.Time
}

func newLRU[V any](max int) *lru[V] {
	return &lru[V]{max: max, items: map[string]*list.Element{}, order: list.New()}
}

// get 取 key; 已到期的删掉并返回 false。
func (c *lru[V]) get(key string, now time.Time) (V, bool) {
	var zero V
	el, ok := c.items[key]
	if !ok {
		return zero, false
	}
	it := el.Value.(*lruItem[V])
	if !now.Before(it.until) {
		c.order.Remove(el)
		delete(c.items, key)
		return zero, false
	}
	c.order.MoveToFront(el)
	return it.value, true
}

// put 放进 key, until 之前有效。表满时先丢最久没用的。
func (c *lru[V]) put(key string, value V, until time.Time) {
	if el, ok := c.items[key]; ok {
		it := el.Value.(*lruItem[V])
		it.value, it.until = value, until
		c.order.MoveToFront(el)
		return
	}
	for c.order.Len() >= c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*lruItem[V]).key)
	}
	c.items[key] = c.order.PushFront(&lruItem[V]{key: key, value: value, until: until})
}

// remove 删掉 key (没有也不报错)。
func (c *lru[V]) remove(key string) {
	if el, ok := c.items[key]; ok {
		c.order.Remove(el)
		delete(c.items, key)
	}
}

// len 表里的项数 (含已到期还没删的)。
func (c *lru[V]) len() int { return c.order.Len() }
