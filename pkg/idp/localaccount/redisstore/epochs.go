package redisstore

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// 吊销纪元: 键 <纪元前缀><用户编号> (空编号 = 全站纪元, 键就是纪元前缀本身), 值是 Unix 秒的十进制串, 带过期
// (纪元的 TTL)。与先前的吊销纪元存储格式相同 (同一个前缀下已有的纪元照样读得出、推得动)。
//
// 推进是一个脚本: 已有更晚的纪元时不动它、只刷新过期 —— 并发的推进不会把纪元往回拨 (先读再写会)。
// 写入的时刻向上取整到秒: 不足一秒的纪元宁可多吊销那一秒里签发的令牌。

var advanceEpochScript = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if cur and tonumber(cur) and tonumber(cur) >= tonumber(ARGV[1]) then
  redis.call('EXPIRE', KEYS[1], ARGV[2])
  return cur
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
return ARGV[1]
`)

// 只删看起来确实是纪元的 (Unix 秒: 十位以上的整数)。前缀配得太宽、盖住了别的键时, 别人的计数之类的小整数不会被删掉。
var purgeEpochScript = redis.NewScript(`
if redis.call('TYPE', KEYS[1]).ok ~= 'string' then return 0 end
local s = redis.call('GET', KEYS[1])
local v = string.match(s, '^%d%d%d%d%d%d%d%d%d%d+$') and tonumber(s)
if v and v < tonumber(ARGV[1]) then redis.call('DEL', KEYS[1]) return 1 end
return 0
`)

func (s *Store) epochKey(key string) string { return s.epochPrefix + key }

// LoadEpoch 值认不出 (不是十进制整数) 时报错而不是当成「没有纪元」: 后者会静默放行一个也许刚被吊销的用户。
// 连不上 Redis 同样报错 (redis.Nil 才是「没有」)。
func (s *Store) LoadEpoch(ctx context.Context, key string) (time.Time, bool, error) {
	v, err := s.c.Get(ctx, s.epochKey(key)).Result()
	if errors.Is(err, redis.Nil) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, wrap("读吊销纪元", err)
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return time.Time{}, false, wrap("读吊销纪元", err)
	}
	return timeOf(sec), true, nil
}

func (s *Store) AdvanceEpoch(ctx context.Context, key string, epoch time.Time) error {
	if err := advanceEpochScript.Run(ctx, s.c, []string{s.epochKey(key)}, unixCeil(epoch), int64(s.epochTTL.Seconds())).Err(); err != nil {
		return wrap("推进吊销纪元", err)
	}
	return nil
}

// PurgeEpochs 扫纪元前缀下的键 (纪元键自带过期, 不跑清理也会消失)。
func (s *Store) PurgeEpochs(ctx context.Context, before time.Time) (int64, error) {
	return s.purgeByScan(ctx, s.epochPrefix, purgeEpochScript, unixCeil(before), "清理吊销纪元")
}
