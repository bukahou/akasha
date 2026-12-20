package redisstore

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 计数: 键 <前缀>c:<维>:<键>, 一个 HASH (n = 次数, f = 首次, l = 最近一次, Unix 秒), 每次计数把过期刷新成计数的 TTL。
// 自增与读回在同一个脚本里: 并发的请求各自拿到自己那一次之后的值。

var bumpCounterScript = redis.NewScript(`
local n = redis.call('HINCRBY', KEYS[1], 'n', 1)
local f = ARGV[1]
if n == 1 then redis.call('HSET', KEYS[1], 'f', ARGV[1]) else f = redis.call('HGET', KEYS[1], 'f') or ARGV[1] end
redis.call('HSET', KEYS[1], 'l', ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return {n, tonumber(f), tonumber(ARGV[1])}
`)

var purgeCounterScript = redis.NewScript(`
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
local l = tonumber(redis.call('HGET', KEYS[1], 'l'))
if l and l < tonumber(ARGV[1]) then redis.call('DEL', KEYS[1]) return 1 end
return 0
`)

func (s *Store) counterKey(dim localaccount.CounterDimension, key string) string {
	return s.prefix + kindCounter + string(dim) + ":" + key
}

func (s *Store) PeekCounter(ctx context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	vals, err := s.c.HMGet(ctx, s.counterKey(dim, key), "n", "f", "l").Result()
	if err != nil {
		return localaccount.CounterState{}, wrap("读计数", err)
	}
	if vals[0] == nil {
		return localaccount.CounterState{}, nil
	}
	var nums [3]int64
	for i, v := range vals {
		str, _ := v.(string)
		if nums[i], err = strconv.ParseInt(str, 10, 64); err != nil {
			return localaccount.CounterState{}, wrap("读计数", err)
		}
	}
	return localaccount.CounterState{Count: int(nums[0]), FirstFailAt: timeOf(nums[1]), LastFailAt: timeOf(nums[2])}, nil
}

func (s *Store) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time) (localaccount.CounterState, error) {
	res, err := bumpCounterScript.Run(ctx, s.c, []string{s.counterKey(dim, key)}, now.Unix(), int64(s.counterTTL.Seconds())).Int64Slice()
	if err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	return localaccount.CounterState{Count: int(res[0]), FirstFailAt: timeOf(res[1]), LastFailAt: timeOf(res[2])}, nil
}

func (s *Store) ResetCounter(ctx context.Context, dim localaccount.CounterDimension, key string) error {
	if err := s.c.Del(ctx, s.counterKey(dim, key)).Err(); err != nil {
		return wrap("清零计数", err)
	}
	return nil
}

func (s *Store) PurgeCounters(ctx context.Context, before time.Time) (int64, error) {
	return s.purgeByScan(ctx, s.prefix+kindCounter, purgeCounterScript, unixCeil(before), "清理计数")
}
