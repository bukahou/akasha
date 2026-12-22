package redisstore

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 计数: 键 <前缀>c:<维>:<键>, 一个 HASH (n = 次数, f = 首次, l = 衰减的起点, 不衰减时就是最近一次, Unix 秒), 每次计数把过期
// 刷新成计数的 TTL。衰减、自增与读回在同一个脚本里: 并发的请求各自拿到自己那一次之后的值。
// 只有次数与「最近一次」、没有减过的旧数据照样读得对: 下一次计数时从「最近一次」起算衰减。

// ARGV = 此刻、过期 (秒)、衰减间隔 (秒, 0 = 不衰减)、封顶。写回用 %.0f: Lua 的数是浮点, 直接转成文字时大数会变成科学计数法,
// 之后就读不成整数了。
var bumpCounterScript = redis.NewScript(`
local now, interval, ceiling = tonumber(ARGV[1]), tonumber(ARGV[3]), tonumber(ARGV[4])
local r = redis.call('HMGET', KEYS[1], 'n', 'f', 'l')
local n, first, from = tonumber(r[1]), tonumber(r[2]) or now, tonumber(r[3]) or now
if not n or n <= 0 then
  n, first, from = 1, now, now
elseif interval == 0 then
  n, from = n + 1, now
else
  local k = math.max(0, math.floor((now - from) / interval))
  n = math.min(ceiling, math.max(0, math.min(ceiling, n) - k) + 1)
  from = from + k * interval
end
redis.call('HSET', KEYS[1], 'n', string.format('%.0f', n), 'f', string.format('%.0f', first), 'l', string.format('%.0f', from))
redis.call('EXPIRE', KEYS[1], ARGV[2])
return {n, first, from}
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
	return localaccount.CounterState{Count: int(nums[0]), FirstFailAt: timeOf(nums[1]), DecayFrom: timeOf(nums[2])}, nil
}

func (s *Store) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	if err := decay.Validate(); err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	res, err := bumpCounterScript.Run(ctx, s.c, []string{s.counterKey(dim, key)}, now.Unix(), int64(s.counterTTL/time.Second),
		int64(decay.Interval/time.Second), decay.Ceiling).Int64Slice()
	if err != nil {
		return localaccount.CounterState{}, wrap("计数", err)
	}
	return localaccount.CounterState{Count: int(res[0]), FirstFailAt: timeOf(res[1]), DecayFrom: timeOf(res[2])}, nil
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
