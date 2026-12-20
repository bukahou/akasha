// Package localaccounttest 本地账号模块短期状态接口的契约测试, 只给测试用。
//
// 每个实现 (memstore、sqlstore、redisstore、应用自己的) 跑同一组断言: 门面的编排依赖的正是这些语义
// (原子自增并回读自己的那一次、轮换区分重放与已登出、一人一码、一次性消费、只前进的纪元……)。
// 过不了这里的实现, 门面在它上面的行为是未定义的, 不管单测多绿。
//
// 用法 (factory 每个子测试调一次, 必须返回干净的存储):
//
//	localaccounttest.RunCounterStore(t, func(t *testing.T) localaccount.CounterStore { return newMyCounters(t) })
//
// 时间都用注入的时钟 (Clock), 断言只要求秒精度: 真实存储大多截到整秒, 保留亚秒也能过, 但不要依赖它。
// 每组断言都有「故意做错」的实现当阳性对照 (本包自己的测试), 证明它们能判红。
package localaccounttest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Base 契约测试里的基准时刻 (UTC, 整秒)。
var Base = time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)

// Clock 注入给实现的时钟; 用例里拨动它模拟时间流逝。
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock 从 Base 开始的时钟。
func NewClock() *Clock { return &Clock{t: Base} }

// Now 当前时刻。
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance 往后拨 d。
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// storeCase 一条契约: 失败时返回说明。
type storeCase[S any] struct {
	name string
	run  func(ctx context.Context, s S, clock *Clock) error
}

func run[S any](t *testing.T, cases []storeCase[S], factory func(t *testing.T, clock *Clock) S) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clock := NewClock()
			if err := c.run(context.Background(), factory(t, clock), clock); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func sameSecond(a, b time.Time) bool { return a.Truncate(time.Second).Equal(b.Truncate(time.Second)) }

func failf(format string, args ...any) error { return fmt.Errorf(format, args...) }

// parallel 并发跑 n 次 f, 收集错误。
func parallel(n int, f func(i int) error) error {
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(i); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	return <-errs
}

// find 按名字取一条契约 (阳性对照用)。
func find[S any](cases []storeCase[S], name string) storeCase[S] {
	for _, c := range cases {
		if c.name == name {
			return c
		}
	}
	panic("localaccounttest: 没有这条契约: " + name)
}
