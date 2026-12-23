// Package redisstore 本地账号模块短期状态的 Redis 实现: 流程状态、计数、码、会话、吊销纪元
// (localaccount.FlowStore、CounterStore、CodeStore、SessionStore、EpochStore)。独立模块: 不用 Redis 的应用不带 go-redis。
//
//	st, _ := redisstore.NewStore(client, redisstore.WithPrefix("app:la:"))  // client 是应用建好的 redis.UniversalClient
//	cfg := localaccount.Config{Flows: st, LoginCounters: st, Codes: st, Sessions: st, Epochs: st, …}
//
// 只验令牌的进程 (网关) 只要纪元: localaccount.NewRevocationChecker(st), 与签发的进程用同一个纪元前缀。
//
// # 要开持久化, 淘汰策略用 noeviction
//
// 放在这里的数据丢了都有后果, 而且没有症状: 纪元丢了, 被吊销的 access 令牌活到有效期结束; 计数丢了, 正在被限的登录提前解开;
// 会话与设定码 (Config.LongCodes, 默认 24 小时) 丢了, 所有人要重新登录、发出去的邀请与重置都作废。所以 Redis 要开持久化
// (AOF), maxmemory-policy 用 noeviction —— allkeys-*、volatile-* 都会按内存淘汰掉这里的键 (每个键都带过期)。
// 与缓存共用一个会淘汰的 Redis 时, 给本包另开一个实例。
//
// 要 Redis 7 起。客户端的超时由应用设: 吊销判定在每个已登录的请求上读纪元, 读超时宜短 (几百毫秒、不重试),
// 判定器自己另有一层超时 (localaccount.WithRevocationTimeout)。
//
// # 一致性
//
// 每个「判断 + 改写」都是一个 Lua 脚本 (Redis 里原子地执行): 计数的自增与读回、码的计次与一次性消费、流程的取出即删、
// 会话的轮换 (区分重放与已登出)、纪元的只前进。多个副本共用一个 Redis 是安全的。
//
// # 键与过期
//
// 键都在前缀之下 (WithPrefix, 默认 DefaultPrefix; 纪元另有 WithEpochPrefix)。每个键都带 Redis 的过期: 流程按它的
// 有效期; 计数按计数的 TTL (每次计数刷新); 码与会话是过期之后再留 1 天、7 天; 纪元按纪元的 TTL。不跑清理时: 键都会过期;
// 会话的过期索引与一个用户的会话集合 (u:<用户>) 里已不存在的编号, 在建会话时顺手去掉 (集合只看建会话的那个用户) ——
// 一个用户的集合最多是「会话过期之后 7 天」之内建过的那些。计数键的长度由门面限住 (localaccount.MaxCounterKeyBytes)。
// 一个用户的会话没有条数上限, 而建会话、列出与吊销他的会话都要把这个集合走一遍 (在一个脚本里): 几千条时建一条约两毫秒。
// 要限条数的应用在登录之后吊销最旧的。
// 计数与纪元的 TTL 短于门面的策略要的保留期时, localaccount.NewAccounts 报 misconfigured (CounterRetention、EpochRetention)。
// 各 Purge 用 SCAN 扫本类的键 (会话用自己的过期索引, 一个脚本最多处理几百条), 量大时慢但不长时间占住 Redis; 跑不跑都行。
//
// 会话的键都带 {s}, 在 Redis 集群里落在同一个槽 (一个脚本要改几把键); 前缀里因此不能有 { 与 }。
// 所以会话在集群里不分片: 全部会话在一个分片上 (内存与吞吐都受那一个分片限); 会话量大时给会话单独一个 Redis 实例
// (localaccount.Config 的各个存储可以分开配)。这是键的布局, 发布之后要改就要迁移。
// 集群只在代码上照顾到了 (SCAN 逐个主节点), 测试只在单实例上跑过。
//
// # 发布
//
// 与库 (pkg/idp) 在同一个提交上打两个 tag: pkg/idp/vX.Y.Z 与 pkg/idp/localaccount/redisstore/vA.B.C;
// 那个提交里本模块 go.mod 的 require 写 pkg/idp vX.Y.Z (仓里平时是占位版本, 靠 replace 指向同一个仓里的库;
// replace 只对本模块自己生效, 引用本模块的应用看到的是 require 里的版本)。发布流水线核对 require 的库版本就是
// 同一个提交上的库 tag, 并在这个组合 (发布的本模块 + 它 require 的库) 上跑一遍本模块的测试。
package redisstore
