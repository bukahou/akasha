package redisstore_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
	"github.com/bukahou/akasha/pkg/idp/localaccount/redisstore"
)

// addrEnv 测试用的 Redis 地址 (host:port; 一个不落盘的临时实例即可)。没配就失败, 只有 go test -short 跳过。
const addrEnv = "IDP_TEST_REDIS_ADDR"

// client 连测试用的 Redis; 测试结束时删掉本测试用过的前缀下的键。
func client(t *testing.T) *redis.Client {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: 跳过需要 Redis 的测试")
	}
	addr := os.Getenv(addrEnv)
	if addr == "" {
		t.Fatalf("未设置 %s。需要 Redis 的测试不能静默跳过: 设置它, 或用 go test -short", addrEnv)
	}
	c := redis.NewClient(&redis.Options{Addr: addr, DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second})
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Ping(ctx).Err(); err != nil {
		t.Fatalf("Redis 不可达: %v", err)
	}
	return c
}

var seq atomic.Int64

// fresh 一个只属于这个子测试的前缀下的存储 (契约要求干净的存储), 结束时删掉这个前缀下的键。
func fresh(t *testing.T, c *redis.Client, clock *localaccounttest.Clock, opts ...redisstore.Option) *redisstore.Store {
	t.Helper()
	prefix := fmt.Sprintf("idptest:%d:%d:", time.Now().UnixNano(), seq.Add(1))
	opts = append([]redisstore.Option{redisstore.WithPrefix(prefix)}, opts...)
	if clock != nil {
		opts = append(opts, redisstore.WithClock(clock.Now))
	}
	s, err := redisstore.NewStore(c, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteKeys(t, c, prefix) })
	return s
}

func deleteKeys(t *testing.T, c *redis.Client, prefix string) {
	ctx := context.Background()
	it := c.Scan(ctx, 0, prefix+"*", 1000).Iterator()
	for it.Next(ctx) {
		c.Del(ctx, it.Val())
	}
	if err := it.Err(); err != nil {
		t.Errorf("清理测试键: %v", err)
	}
}

func TestContracts(t *testing.T) {
	c := client(t)
	t.Run("counters", func(t *testing.T) {
		localaccounttest.RunCounterStore(t, func(t *testing.T) localaccount.CounterStore { return fresh(t, c, nil) })
	})
	t.Run("codes", func(t *testing.T) {
		localaccounttest.RunCodeStore(t, func(t *testing.T) localaccount.CodeStore { return fresh(t, c, nil) })
	})
	t.Run("flows", func(t *testing.T) {
		localaccounttest.RunFlowStore(t, func(t *testing.T, clock *localaccounttest.Clock) localaccount.FlowStore { return fresh(t, c, clock) })
	})
	t.Run("sessions", func(t *testing.T) {
		localaccounttest.RunSessionStore(t, func(t *testing.T, clock *localaccounttest.Clock) localaccount.SessionStore {
			return fresh(t, c, clock)
		})
	})
	t.Run("epochs", func(t *testing.T) {
		localaccounttest.RunEpochStore(t, func(t *testing.T) localaccount.EpochStore { return fresh(t, c, nil) })
	})
}

func TestNewStore_参数(t *testing.T) {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer c.Close()
	for name, opts := range map[string][]redisstore.Option{
		"空前缀":      {redisstore.WithPrefix("")},
		"前缀带花括号":   {redisstore.WithPrefix("app:{x}:")},
		"纪元前缀重叠":   {redisstore.WithPrefix("app:"), redisstore.WithEpochPrefix("app:")},
		"纪元前缀包住别的": {redisstore.WithPrefix("app:"), redisstore.WithEpochPrefix("app:c")},
		"纪元前缀太短":   {redisstore.WithPrefix("app:"), redisstore.WithEpochPrefix("r:")},
		"纪元前缀没有分隔": {redisstore.WithPrefix("app:"), redisstore.WithEpochPrefix("legacy")},
		"计数过期为零":   {redisstore.WithCounterTTL(0)},
		"纪元过期为负":   {redisstore.WithEpochTTL(-time.Second)},
	} {
		if _, err := redisstore.NewStore(c, opts...); err == nil {
			t.Errorf("%s: 构造成功了", name)
		}
	}
	if _, err := redisstore.NewStore(nil); err == nil {
		t.Error("客户端为 nil 时构造成功了")
	}
	if _, err := redisstore.NewStore(c, redisstore.WithPrefix("app:"), redisstore.WithEpochPrefix("legacy:revoke:")); err != nil {
		t.Errorf("各自独立的前缀: %v", err)
	}
}

// 纪元前缀配得太宽、盖住了别的应用的键: 清理只删纪元, 不碰别人的值。
func TestPurgeEpochs_不删别人的键(t *testing.T) {
	c := client(t)
	ctx := t.Context()
	prefix := fmt.Sprintf("idptest:wide:%d:", time.Now().UnixNano())
	t.Cleanup(func() { deleteKeys(t, c, prefix) })
	s, err := redisstore.NewStore(c, redisstore.WithEpochPrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	others := map[string]string{"other:retries": "3", "other:name": "bob", "other:ratio": "0.5", "other:float": "1e9", "other:big": "999999999", "other:neg": "-1893553446"}
	for k, v := range others {
		if err := c.Set(ctx, prefix+k, v, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"", "u-1"} {
		if err := s.AdvanceEpoch(ctx, id, localaccounttest.Base); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PurgeEpochs(ctx, localaccounttest.Base.Add(time.Hour)); err != nil || n != 2 {
		t.Errorf("清了 %d 个 (%v), 期望只有两个纪元", n, err)
	}
	for k, v := range others {
		if got, err := c.Get(ctx, prefix+k).Result(); err != nil || got != v {
			t.Errorf("别人的键 %s 变成了 %q (%v)", k, got, err)
		}
	}
}

// 连不上 Redis 时读纪元报错, 不当成「没有纪元」(那会静默放行一个也许刚被吊销的用户)。
func TestEpochs_连不上时报错(t *testing.T) {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	defer c.Close()
	s, err := redisstore.NewStore(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.LoadEpoch(context.Background(), "u1"); err == nil || found {
		t.Errorf("连不上时得到 (found=%v, %v), 期望报错", found, err)
	}
}

// 键都带 Redis 的过期 (不跑清理也不会无限增长); 会话的键在集群里落在同一个槽。
func TestKeys_都带过期(t *testing.T) {
	c := client(t)
	ctx := t.Context()
	prefix := fmt.Sprintf("idptest:ttl:%d:", time.Now().UnixNano())
	s, err := redisstore.NewStore(c, redisstore.WithPrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteKeys(t, c, prefix) })
	now := time.Now()
	if err := s.PutFlow(ctx, "f", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BumpCounter(ctx, localaccount.CounterLoginAccount, "k", now, localaccount.CounterDecay{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueCode(ctx, localaccount.CodeRecord{Purpose: "register", Subject: "a@example.com", ExpiresAt: now.Add(10 * time.Minute)}, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, localaccount.SessionRecord{UserID: "u1", CreatedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}, localaccount.RefreshHashes{Token: []byte("h"), Family: []byte("g")}); err != nil {
		t.Fatal(err)
	}
	if err := s.AdvanceEpoch(ctx, "u1", now); err != nil {
		t.Fatal(err)
	}
	keys, err := c.Keys(ctx, prefix+"*").Result()
	if err != nil || len(keys) < 7 {
		t.Fatalf("键 %v (%v)", keys, err)
	}
	for _, k := range keys {
		ttl, err := c.TTL(ctx, k).Result()
		if err != nil || ttl <= 0 {
			t.Errorf("%s 没有过期 (%v, %v)", k, ttl, err)
		}
		if strings.Contains(k, "{") && !strings.Contains(k, "{s}") {
			t.Errorf("%s: 带花括号的只该是会话的键", k)
		}
	}
}
