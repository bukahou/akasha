package redisstore

import "github.com/redis/go-redis/v9"

// 会话的脚本。KEYS[1] 是会话这一类键的公共前缀 T (= <前缀>{s}); 脚本里由它拼出要动的键 (都带 {s}, 在集群里是同一个槽):
//
//	T r:<编号>     HASH: u 用户、h 当前哈希、p 上一个哈希、g 家族哈希 (从 gokit 搬过来、还没续过期的为空)、c 建立、la 最近活动、
//	               e 过期、ra 轮换、dd/ds 设备、m 方式、lv 等级、aa 认证时刻、rv 吊销 (0/1)
//	T h:<哈希>     → 编号 (按当前哈希找)
//	T p:<哈希>     → 编号 (按上一个哈希认出刚换掉的那一张)
//	T g:<哈希>     → 编号 (按家族认出更早用过的)
//	T u:<用户>     SET: 这个用户的会话编号
//	T x            ZSET: 编号 → 过期时刻 (清理用)
//
// 哈希是十六进制串。时刻是 Unix 秒; 「有效」= rv 为 0 且 e > 此刻 (此刻由调用方给)。键的过期 = 会话过期 + 7 天。

const sessionLuaHelpers = extendLua + `
local T = KEYS[1]
local function keepAll(id, rec, at)
  extend(T..'r:'..id, at)
  extend(T..'h:'..rec.h, at)
  if rec.p and rec.p ~= '' then extend(T..'p:'..rec.p, at) end
  if rec.g and rec.g ~= '' then extend(T..'g:'..rec.g, at) end
  extend(T..'u:'..rec.u, at)
  extend(T..'x', at)
end
local function load(id)
  local flat = redis.call('HGETALL', T..'r:'..id)
  if #flat == 0 then return nil end
  local rec = {}
  for i = 1, #flat, 2 do rec[flat[i]] = flat[i+1] end
  return rec, flat
end
local function valid(rec, now) return rec.rv == '0' and tonumber(rec.e) > tonumber(now) end
-- 家族记成 g (空 = 没有), 连同它的索引
local function setFamily(id, rec, g)
  if rec.g and rec.g ~= '' and rec.g ~= g then redis.call('DEL', T..'g:'..rec.g) end
  redis.call('HSET', T..'r:'..id, 'g', g)
  if g ~= '' then redis.call('SET', T..'g:'..g, id) end
end
-- 换成新的一张: 旧的挪进「上一个」
local function replaceHash(id, rec, h, g)
  if rec.p ~= '' then redis.call('DEL', T..'p:'..rec.p) end
  redis.call('HSET', T..'r:'..id, 'p', rec.h, 'h', h)
  redis.call('DEL', T..'h:'..rec.h)
  redis.call('SET', T..'h:'..h, id)
  redis.call('SET', T..'p:'..rec.h, id)
  setFamily(id, rec, g)
end
`

// create: ARGV = 编号、用户、哈希、家族哈希、建立、最近活动、过期、轮换、设备描述、设备来源、方式、等级、认证时刻、保留到、索引清到。
var createSessionScript = redis.NewScript(sessionLuaHelpers + `
local id = ARGV[1]
redis.call('HSET', T..'r:'..id, 'u', ARGV[2], 'h', ARGV[3], 'p', '', 'c', ARGV[5], 'la', ARGV[6], 'e', ARGV[7], 'ra', ARGV[8],
  'dd', ARGV[9], 'ds', ARGV[10], 'm', ARGV[11], 'lv', ARGV[12], 'aa', ARGV[13], 'rv', '0')
setFamily(id, {}, ARGV[4])
redis.call('SET', T..'h:'..ARGV[3], id)
-- 这个用户的集合里, 记录已被 Redis 过期掉的编号顺手去掉 (只看这一个用户的, 代价有界): 常登录的用户每次建会话都刷新
-- 集合的过期, 不清就只增不减
for _, old in ipairs(redis.call('SMEMBERS', T..'u:'..ARGV[2])) do
  if redis.call('EXISTS', T..'r:'..old) == 0 then redis.call('SREM', T..'u:'..ARGV[2], old) end
end
redis.call('SADD', T..'u:'..ARGV[2], id)
redis.call('ZADD', T..'x', ARGV[7], id)
-- 清理索引里过期超过保留期的编号 (它们的键早已被 Redis 自己过期掉了): 不跑清理时索引也不会无限长
redis.call('ZREMRANGEBYSCORE', T..'x', '-inf', '(' .. ARGV[15])
keepAll(id, {h = ARGV[3], g = ARGV[4], u = ARGV[2]}, tonumber(ARGV[14]))
return 1
`)

// rotate: ARGV = 旧哈希、旧家族 (空 = 没有)、新哈希、新家族、新过期、此次时刻、设备描述、设备来源、此刻、保留到。
// 返回 {1, 编号, 记录} 轮换了; {2, 编号, 用户, 轮换时刻} 刚换掉的那一张; {4, 编号, 用户, 轮换时刻} 更早用过的;
// {3, 编号, 用户} 会话已失效 (不论命中哪一个); {0} 查无来历。
var rotateSessionScript = redis.NewScript(sessionLuaHelpers + `
local id = redis.call('GET', T..'h:'..ARGV[1])
if id then
  local rec = load(id)
  if rec and rec.h == ARGV[1] and valid(rec, ARGV[9]) then
    replaceHash(id, rec, ARGV[3], ARGV[4])
    redis.call('HSET', T..'r:'..id, 'e', ARGV[5], 'la', ARGV[6], 'ra', ARGV[6], 'dd', ARGV[7], 'ds', ARGV[8])
    redis.call('ZADD', T..'x', ARGV[5], id)
    local cur, flat = load(id)
    keepAll(id, cur, tonumber(ARGV[10]))
    return {1, id, flat}
  end
end
local function owner(key, code)
  local id = redis.call('GET', key)
  local rec = id and load(id)
  if not rec then return nil end
  if not valid(rec, ARGV[9]) then return {3, id, rec.u} end
  return {code, id, rec.u, rec.ra}
end
return owner(T..'p:'..ARGV[1], 2) or (ARGV[2] ~= '' and owner(T..'g:'..ARGV[2], 4)) or owner(T..'h:'..ARGV[1], 3) or {0}
`)

// reissue: ARGV = 编号、上一个哈希、新哈希、新家族、新过期、此次时刻、此刻、保留到。上一个哈希不动。
var reissueSessionScript = redis.NewScript(sessionLuaHelpers + `
local id = ARGV[1]
local rec = load(id)
if not rec or rec.p ~= ARGV[2] or not valid(rec, ARGV[7]) then return {0} end
redis.call('DEL', T..'h:'..rec.h)
redis.call('HSET', T..'r:'..id, 'h', ARGV[3], 'e', ARGV[5], 'la', ARGV[6], 'ra', ARGV[6])
redis.call('SET', T..'h:'..ARGV[3], id)
setFamily(id, rec, ARGV[4])
redis.call('ZADD', T..'x', ARGV[5], id)
local cur, flat = load(id)
keepAll(id, cur, tonumber(ARGV[8]))
return {1, id, flat}
`)

// elevate: ARGV = 用户、旧哈希、新哈希、新家族、方式、等级、此次时刻、此刻。
var elevateSessionScript = redis.NewScript(sessionLuaHelpers + `
local id = redis.call('GET', T..'h:'..ARGV[2])
if not id then return {0} end
local rec = load(id)
if not rec or rec.u ~= ARGV[1] or rec.h ~= ARGV[2] or not valid(rec, ARGV[8]) then return {0} end
replaceHash(id, rec, ARGV[3], ARGV[4])
redis.call('HSET', T..'r:'..id, 'm', ARGV[5], 'lv', ARGV[6], 'aa', ARGV[7], 'la', ARGV[7], 'ra', ARGV[7])
local cur, flat = load(id)
keepAll(id, cur, tonumber(redis.call('EXPIRETIME', T..'r:'..id)))
return {1, id, flat}
`)

var revokeByHashScript = redis.NewScript(sessionLuaHelpers + `
local id = redis.call('GET', T..'h:'..ARGV[1])
if id and redis.call('EXISTS', T..'r:'..id) == 1 then redis.call('HSET', T..'r:'..id, 'rv', '1') end
return 1
`)

// revokeOne: ARGV = 用户、编号、此刻。返回 1 = 吊销了。
var revokeOneScript = redis.NewScript(sessionLuaHelpers + `
local rec = load(ARGV[2])
if not rec or rec.u ~= ARGV[1] or not valid(rec, ARGV[3]) then return 0 end
redis.call('HSET', T..'r:'..ARGV[2], 'rv', '1')
return 1
`)

// revokeUser: ARGV = 用户、要留下的编号 (空 = 全部)。返回吊销的条数; 顺手去掉集合里已不存在的编号。
var revokeUserScript = redis.NewScript(sessionLuaHelpers + `
local n = 0
for _, id in ipairs(redis.call('SMEMBERS', T..'u:'..ARGV[1])) do
  local rec = load(id)
  if not rec then
    redis.call('SREM', T..'u:'..ARGV[1], id)
  elseif id ~= ARGV[2] and rec.rv == '0' then
    redis.call('HSET', T..'r:'..id, 'rv', '1')
    n = n + 1
  end
end
return n
`)

// dropLua 删掉一条会话的全部键 (记录、三个哈希索引、集合与过期索引里的编号)。
const dropLua = `
local function drop(id, rec)
  redis.call('DEL', T..'r:'..id, T..'h:'..rec.h)
  if rec.p and rec.p ~= '' and redis.call('GET', T..'p:'..rec.p) == id then redis.call('DEL', T..'p:'..rec.p) end
  if rec.g and rec.g ~= '' then redis.call('DEL', T..'g:'..rec.g) end
  redis.call('SREM', T..'u:'..rec.u, id)
  redis.call('ZREM', T..'x', id)
end
`

var deleteUserSessionsScript = redis.NewScript(sessionLuaHelpers + dropLua + `
local n = 0
for _, id in ipairs(redis.call('SMEMBERS', T..'u:'..ARGV[1])) do
  local rec = load(id)
  if rec then drop(id, rec) n = n + 1 end
end
redis.call('DEL', T..'u:'..ARGV[1])
return n
`)

// purge: ARGV = 截止时刻 (过期早于它的删)、这一次最多处理几条。返回 {处理了几条, 删了几条}。处理过的每一条都离开了
// 「早于截止时刻」这一段 (删掉、去掉已不存在的编号, 或按记录里的过期改正索引), 所以一次次跑下去一定会完。
var purgeSessionsScript = redis.NewScript(sessionLuaHelpers + dropLua + `
local ids = redis.call('ZRANGEBYSCORE', T..'x', '-inf', '(' .. ARGV[1], 'LIMIT', 0, ARGV[2])
local n = 0
for _, id in ipairs(ids) do
  local rec = load(id)
  if rec and tonumber(rec.e) < tonumber(ARGV[1]) then
    drop(id, rec)
    n = n + 1
  elseif rec then
    redis.call('ZADD', T..'x', rec.e, id)
  else
    redis.call('ZREM', T..'x', id)
  end
end
return {#ids, n}
`)

// revokeCreatedBefore: ARGV = 界限、编号…… 返回这几条里吊销了几条 (建立得早于界限、原来没吊销的)。
var revokeCreatedBeforeScript = redis.NewScript(sessionLuaHelpers + `
local n = 0
for i = 2, #ARGV do
  local r = redis.call('HMGET', T..'r:'..ARGV[i], 'c', 'rv')
  if r[1] and r[2] == '0' and tonumber(r[1]) < tonumber(ARGV[1]) then
    redis.call('HSET', T..'r:'..ARGV[i], 'rv', '1')
    n = n + 1
  end
end
return n
`)
