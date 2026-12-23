package redisstore

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// 流程状态: 键 <前缀>f:<流程键>, 一个 HASH (v = 值, e = 过期的 Unix 秒), 带 Redis 的过期 (ttl)。
// 取出是一个脚本 (读完即删): 并发取同一个键只有一方拿到。

var putFlowScript = redis.NewScript(`
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'v', ARGV[1], 'e', ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1
`)

var takeFlowScript = redis.NewScript(`
local r = redis.call('HMGET', KEYS[1], 'v', 'e')
redis.call('DEL', KEYS[1])
return r
`)

var purgeFlowScript = redis.NewScript(`
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
local e = tonumber(redis.call('HGET', KEYS[1], 'e'))
if e and e < tonumber(ARGV[1]) then redis.call('DEL', KEYS[1]) return 1 end
return 0
`)

func (s *Store) flowKey(key string) string { return s.prefix + kindFlow + key }

func (s *Store) PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	exp := s.now().Add(ttl).Unix()
	ms := max(ttl.Milliseconds(), 1)
	if err := putFlowScript.Run(ctx, s.c, []string{s.flowKey(key)}, value, exp, ms).Err(); err != nil {
		return wrap("写流程状态", err)
	}
	return nil
}

func (s *Store) TakeFlow(ctx context.Context, key string) ([]byte, bool, error) {
	res, err := takeFlowScript.Run(ctx, s.c, []string{s.flowKey(key)}).Slice()
	if err != nil {
		return nil, false, wrap("取流程状态", err)
	}
	if len(res) != 2 || res[0] == nil {
		return nil, false, nil
	}
	v, ok1 := res[0].(string)
	es, ok2 := res[1].(string)
	exp, err := strconv.ParseInt(es, 10, 64)
	if !ok1 || !ok2 || err != nil {
		return nil, false, wrap("取流程状态", errors.New("值的格式不对"))
	}
	if exp <= s.now().Unix() {
		return nil, false, nil
	}
	return []byte(v), true, nil
}

func (s *Store) PurgeFlows(ctx context.Context, before time.Time) (int64, error) {
	return s.purgeByScan(ctx, s.prefix+kindFlow, purgeFlowScript, unixCeil(before), "清理流程状态")
}

// purgeByScan 扫一类键, 每个键跑一次 script (返回删了几条)。集群里几个主节点同时扫, 条数用原子加。
func (s *Store) purgeByScan(ctx context.Context, prefix string, script *redis.Script, before int64, what string) (int64, error) {
	var n atomic.Int64
	err := s.scanKeys(ctx, prefix, func(ctx context.Context, c redis.Cmdable, key string) error {
		d, err := script.Run(ctx, c, []string{key}, before).Int64()
		n.Add(d)
		return err
	})
	if err != nil {
		return n.Load(), wrap(what, err)
	}
	return n.Load(), nil
}
