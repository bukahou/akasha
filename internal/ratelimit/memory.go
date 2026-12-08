package ratelimit

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Memory 进程内的 Limiter: 每个 key 一个令牌桶 (golang.org/x/time/rate)。
//
// # 有界
//
// key 来自请求 (来源地址、client_id), 不能让它把表撑到无限大:
//   - 一个 key 只要隔了"桶从空到满"那么久没来, 它的桶就和新 key 的一模一样, 丢掉不损失
//     任何信息。每次 Take 顺手丢掉这样的 key (表按最近使用排序, 只看队尾)。
//   - 表满时丢掉最久没用的那个 key, 哪怕它的桶还没满。代价是那个 key 下次来时重新拿到
//     一整桶 —— 表满只会出现在来源数量超过上限的时候 (大规模分布式请求), 那种流量
//     该由入口一层挡, 这里宁可放行也不让内存失控。
type Memory struct {
	rule    Rule
	maxKeys int
	idle    time.Duration
	now     func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element // 值是 *bucket
	order   *list.List               // 最近用过的在前
}

type bucket struct {
	key      string
	limiter  *rate.Limiter
	lastSeen time.Time
}

var errMaxKeysNotPositive = errors.New("限流表的容量必须至少为 1")

// NewMemory 按 rule 给每个 key 一个令牌桶, 表里最多 maxKeys 个 key。
func NewMemory(rule Rule, maxKeys int) (*Memory, error) {
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	if maxKeys < 1 {
		return nil, errMaxKeysNotPositive
	}
	return &Memory{
		rule:    rule,
		maxKeys: maxKeys,
		idle:    rule.refillTime(),
		now:     time.Now,
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}, nil
}

// Take 为 key 占一个配额 (见 Limiter)。
func (m *Memory) Take(_ context.Context, key string) Decision {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.dropIdle(now)
	b := m.bucketFor(key, now)
	res := b.limiter.ReserveN(now, 1)
	if !res.OK() {
		// Burst 至少为 1 (Validate 保证), 占 1 个不会超出桶的容量; 走到这里说明规则被改坏了
		return Decision{RetryAfter: m.idle}
	}
	if delay := res.DelayFrom(now); delay > 0 {
		// 不排队等: 把这次预约撤掉 (撤销发生在预约的同一时刻, 配额全部还回),
		// 告诉调用方多久之后再来
		res.CancelAt(now)
		return Decision{RetryAfter: delay}
	}
	return Decision{Allowed: true}
}

// Size 表里现在有多少个 key。
func (m *Memory) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// bucketFor 取 key 的桶并标为最近用过; 没有就新建 (表满时先丢掉最久没用的)。调用方持有 mu。
func (m *Memory) bucketFor(key string, now time.Time) *bucket {
	if el, ok := m.entries[key]; ok {
		b := el.Value.(*bucket)
		b.lastSeen = now
		m.order.MoveToFront(el)
		return b
	}
	for len(m.entries) >= m.maxKeys {
		m.remove(m.order.Back())
	}
	b := &bucket{key: key, limiter: rate.NewLimiter(rate.Limit(m.rule.Rate), m.rule.Burst), lastSeen: now}
	m.entries[key] = m.order.PushFront(b)
	return b
}

// dropIdle 从队尾丢掉已经闲置到桶满的 key。调用方持有 mu。
func (m *Memory) dropIdle(now time.Time) {
	for el := m.order.Back(); el != nil; el = m.order.Back() {
		if now.Sub(el.Value.(*bucket).lastSeen) < m.idle {
			return
		}
		m.remove(el)
	}
}

func (m *Memory) remove(el *list.Element) {
	m.order.Remove(el)
	delete(m.entries, el.Value.(*bucket).key)
}
