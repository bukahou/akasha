package redisstore

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 码: 一个主体的全部码在一个 HASH 里 (键 <前缀>k:<主体>), 每个用途一组字段 <用途>|id、|h (哈希)、|pl (附带数据)、
// |a (次数)、|e (过期的 Unix 秒)、|c (用过没有)。一人一码: 重发覆盖这一组字段 (编号随之换掉, 旧码的计次与消费
// 都匹配不到)。键的过期 = 最晚过期的码 + 1 天。
//
// 编号是 <用途>:<随机串>:<主体的 base64url>: 计次与消费只给编号, 从它找回是哪个键的哪一组字段。

var issueCodeScript = redis.NewScript(extendLua + `
local p = ARGV[1]
redis.call('HSET', KEYS[1], p..'|id', ARGV[2], p..'|h', ARGV[3], p..'|pl', ARGV[4], p..'|a', 0, p..'|e', ARGV[5], p..'|c', 0)
extend(KEYS[1], tonumber(ARGV[6]))
return 1
`)

var bumpCodeScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], ARGV[1]..'|id') ~= ARGV[2] then return 0 end
return redis.call('HINCRBY', KEYS[1], ARGV[1]..'|a', 1)
`)

var consumeCodeScript = redis.NewScript(`
local p = ARGV[1]
if redis.call('HGET', KEYS[1], p..'|id') ~= ARGV[2] or redis.call('HGET', KEYS[1], p..'|c') ~= '0' then return 0 end
redis.call('HSET', KEYS[1], p..'|c', 1)
return 1
`)

var deleteCodesScript = redis.NewScript(`
local n = 0
for _, f in ipairs(redis.call('HKEYS', KEYS[1])) do
  if string.sub(f, -3) == '|id' then n = n + 1 end
end
redis.call('DEL', KEYS[1])
return n
`)

var purgeCodesScript = redis.NewScript(`
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
local n = 0
for _, f in ipairs(redis.call('HKEYS', KEYS[1])) do
  if string.sub(f, -3) == '|id' then
    local p = string.sub(f, 1, -4)
    local e = tonumber(redis.call('HGET', KEYS[1], p..'|e'))
    if e and e < tonumber(ARGV[1]) then
      redis.call('HDEL', KEYS[1], p..'|id', p..'|h', p..'|pl', p..'|a', p..'|e', p..'|c')
      n = n + 1
    end
  end
end
if redis.call('HLEN', KEYS[1]) == 0 then redis.call('DEL', KEYS[1]) end
return n
`)

func (s *Store) codeKey(subject string) string { return s.prefix + kindCode + subject }

// errBadPurpose 用途里有分隔符 (库的用途都是小写字母与下划线, 到不了这里)。
var errBadPurpose = errors.New("用途里不能有 : 或 |")

func (s *Store) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	if rec.Purpose == "" || strings.ContainsAny(rec.Purpose, ":|") {
		return "", wrap("写码", errBadPurpose)
	}
	id := rec.Purpose + ":" + newID() + ":" + base64.RawURLEncoding.EncodeToString([]byte(rec.Subject))
	exp := rec.ExpiresAt.Unix()
	keep := rec.ExpiresAt.Add(codeRetention).Unix()
	if err := issueCodeScript.Run(ctx, s.c, []string{s.codeKey(rec.Subject)}, rec.Purpose, id, hash, rec.Payload, exp, keep).Err(); err != nil {
		return "", wrap("写码", err)
	}
	return id, nil
}

func (s *Store) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	p := purpose + "|"
	vals, err := s.c.HMGet(ctx, s.codeKey(subject), p+"id", p+"h", p+"pl", p+"a", p+"e", p+"c").Result()
	if err != nil {
		return localaccount.CodeRecord{}, nil, false, wrap("取码", err)
	}
	str := func(i int) string { v, _ := vals[i].(string); return v }
	if vals[0] == nil || str(5) != "0" {
		return localaccount.CodeRecord{}, nil, false, nil
	}
	attempts, err1 := strconv.Atoi(str(3))
	exp, err2 := strconv.ParseInt(str(4), 10, 64)
	if err := errors.Join(err1, err2); err != nil {
		return localaccount.CodeRecord{}, nil, false, wrap("取码", err)
	}
	rec := localaccount.CodeRecord{ID: str(0), Purpose: purpose, Subject: subject, Payload: str(2), Attempts: attempts, ExpiresAt: timeOf(exp)}
	return rec, []byte(str(1)), true, nil
}

// parseCodeID 编号 → (键, 用途); 认不出的编号 ok 为 false (当作查无此码)。
func (s *Store) parseCodeID(id string) (key, purpose string, ok bool) {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	subject, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", false
	}
	return s.codeKey(string(subject)), parts[0], true
}

func (s *Store) BumpCodeAttempts(ctx context.Context, id string) (int, error) {
	key, purpose, ok := s.parseCodeID(id)
	if !ok {
		return 0, nil
	}
	n, err := bumpCodeScript.Run(ctx, s.c, []string{key}, purpose, id).Int()
	if err != nil {
		return 0, wrap("给码计次", err)
	}
	return n, nil
}

func (s *Store) ConsumeCode(ctx context.Context, id string, _ time.Time) (bool, error) {
	key, purpose, ok := s.parseCodeID(id)
	if !ok {
		return false, nil
	}
	n, err := consumeCodeScript.Run(ctx, s.c, []string{key}, purpose, id).Int()
	if err != nil {
		return false, wrap("消费码", err)
	}
	return n == 1, nil
}

func (s *Store) DeleteCodesBySubject(ctx context.Context, subject string) (int64, error) {
	n, err := deleteCodesScript.Run(ctx, s.c, []string{s.codeKey(subject)}).Int64()
	if err != nil {
		return 0, wrap("删码", err)
	}
	return n, nil
}

func (s *Store) PurgeCodes(ctx context.Context, before time.Time) (int64, error) {
	return s.purgeByScan(ctx, s.prefix+kindCode, purgeCodesScript, unixCeil(before), "清理码")
}
