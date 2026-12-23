package redisstore_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/redisstore"
)

const manySessions = 1200

// createMany 建 manySessions 条会话, 第 i 条的建立与过期时刻由 times 给。
func createMany(t *testing.T, s *redisstore.Store, times func(i int) (created, expires time.Time)) {
	t.Helper()
	for i := range manySessions {
		created, expires := times(i)
		if _, err := s.CreateSession(t.Context(), localaccount.SessionRecord{UserID: account.UserID(fmt.Sprint("u", i%50)), CreatedAt: created,
			LastActiveAt: created, ExpiresAt: expires}, localaccount.RefreshHashes{Token: []byte(fmt.Sprint("h", i)), Family: []byte(fmt.Sprint("g", i))}); err != nil {
			t.Fatal(err)
		}
	}
}

// scriptSizes 记下每个脚本动了几条会话: 数每一次脚本调用返回的条数 (清理)、或交进去的编号数 (吊销全部)。
type scriptSizes struct{ calls, largest int }

func (h *scriptSizes) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *scriptSizes) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *scriptSizes) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if c, ok := cmd.(*redis.Cmd); ok && strings.HasPrefix(cmd.Name(), "eval") && err == nil {
			h.calls++
			size := len(cmd.Args()) - 5 // evalsha 脚本 键数 键 界限 编号……
			if res, _ := c.Slice(); len(res) == 2 {
				n, _ := res[0].(int64)
				size = int(n)
			}
			h.largest = max(h.largest, size)
		}
		return err
	}
}

// 清理与吊销全部一批一批地跑: 一个脚本最多动几百条, 不让整个 Redis 停在一个脚本上。
func TestSessions_分批(t *testing.T) {
	at := localaccounttest.Base
	c := client(t)
	t.Run("清理", func(t *testing.T) {
		clock := localaccounttest.NewClock()
		s := fresh(t, c, clock)
		// Redis 按自己的时间让键过期, 用很远的将来当「已过期」, 只看索引里的过期时刻
		createMany(t, s, func(i int) (time.Time, time.Time) { return at, at.Add(time.Duration(i) * time.Second) })
		sizes := &scriptSizes{}
		c.AddHook(sizes)
		if n, err := s.PurgeSessions(t.Context(), at.Add((manySessions-5)*time.Second)); err != nil || n != manySessions-5 {
			t.Fatalf("清了 %d 条 (%v), 期望 %d", n, err, manySessions-5)
		}
		if sizes.calls < 3 || sizes.largest > 500 {
			t.Errorf("%d 个脚本、最多一次 %d 条: 期望每个脚本至多 500 条", sizes.calls, sizes.largest)
		}
		if n, err := s.PurgeSessions(t.Context(), at.Add((manySessions-5)*time.Second)); err != nil || n != 0 {
			t.Errorf("再清一次: (%d, %v)", n, err)
		}
	})
	t.Run("吊销全部", func(t *testing.T) {
		c := client(t)
		clock := localaccounttest.NewClock()
		s := fresh(t, c, clock)
		createMany(t, s, func(i int) (time.Time, time.Time) {
			return at.Add(time.Duration(i%10) * time.Second), at.Add(time.Hour) // 每十条里有一条建在界限上
		})
		sizes := &scriptSizes{}
		c.AddHook(sizes)
		if n, err := s.RevokeSessionsCreatedBefore(t.Context(), at.Add(9*time.Second)); err != nil || n != manySessions*9/10 {
			t.Fatalf("吊销 %d 条 (%v), 期望 %d", n, err, manySessions*9/10)
		}
		if sizes.calls < 3 || sizes.largest > 500 {
			t.Errorf("%d 个脚本、最多一次 %d 条", sizes.calls, sizes.largest)
		}
		left := 0
		for i := range 50 {
			list, err := s.ListUserSessions(t.Context(), account.UserID(fmt.Sprint("u", i)))
			if err != nil {
				t.Fatal(err)
			}
			left += len(list)
		}
		if left != manySessions/10 {
			t.Errorf("还有 %d 条有效, 期望 %d", left, manySessions/10)
		}
	})
}

// 集群下各主节点同时扫, 删掉的条数要一条不少地加起来 (-race 也不报)。没有真的集群: 让集群客户端把同一个实例的两个地址
// 当成两个主节点。
func TestPurge_集群的主节点同时扫(t *testing.T) {
	single := client(t)
	_, port, _ := strings.Cut(os.Getenv(addrEnv), ":")
	cluster := redis.NewClusterClient(&redis.ClusterOptions{ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) {
		return []redis.ClusterSlot{
			{Start: 0, End: 8191, Nodes: []redis.ClusterNode{{Addr: "127.0.0.1:" + port}}},
			{Start: 8192, End: 16383, Nodes: []redis.ClusterNode{{Addr: "localhost:" + port}}},
		}, nil
	}})
	t.Cleanup(func() { cluster.Close() })
	prefix := fmt.Sprintf("idptest:cluster:%d:", time.Now().UnixNano())
	s, err := redisstore.NewStore(cluster, redisstore.WithPrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteKeys(t, single, prefix) })
	const keys = 400
	for i := range keys {
		if _, err := s.BumpCounter(t.Context(), localaccount.CounterLoginAccount, strconv.Itoa(i), localaccounttest.Base, localaccount.CounterDecay{}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PurgeCounters(t.Context(), localaccounttest.Base.Add(time.Hour)); err != nil || n != keys {
		t.Errorf("清了 %d 条 (%v), 期望 %d", n, err, keys)
	}
}
