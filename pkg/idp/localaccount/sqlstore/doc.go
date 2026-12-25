// Package sqlstore 本地账号模块的 database/sql 实现: 口令、流程状态、计数、码、会话、吊销纪元
// (localaccount.PasswordStore、FlowStore、CounterStore、CodeStore、SessionStore、EpochStore), 方言 SQLite 与 MySQL / TiDB。
//
// 本包不引入任何 SQL 驱动 (驱动由应用选、由应用注册), 也不建表、不迁移:
//
//	db, _ := sql.Open(驱动名, dsn)                          // 应用自己的连接
//	steps := sqlstore.MySQL.Migrations()                     // 编号的建表步骤, 放进应用的迁移工具
//	if err := sqlstore.CheckSchema(ctx, db, sqlstore.MySQL); err != nil { … 拒绝启动 }
//	st, _ := sqlstore.NewStore(db, sqlstore.MySQL)
//	cfg := localaccount.Config{Passwords: st, Flows: st, LoginCounters: st, Codes: st, Sessions: st, Epochs: st, …}
//
// 每一样可以单独选后端 (计数放 Redis、码与会话放这里……), 也可以只用其中几样 (已有口令列的应用自己实现 PasswordStore)。
// 契约测试 (localaccounttest) 对 SQLite、MySQL 8、TiDB 各跑一遍, 在不发布的子模块 pkg/idp/examples 里 (驱动只出现在那里)。
//
// # 存法
//
//   - 时刻一律存 UTC 的 Unix 秒 (整数), 不受连接的 time_zone 影响。过期时刻写入时舍去不足一秒的部分 (只会提前),
//     吊销纪元向上取整 (宁可多吊销那一秒)。
//   - 键与编号逐字节比较: 登录名 Alice 与 alice 是两个计数键 (与 SQLite、内存实现一致)。应用的用户表按不分大小写的
//     排序规则找人时, 门面在原文之外另计找到的账号的存值, 换着写法试的照样计进同一个桶。
//   - 计数的键超过 255 字节时换成它的摘要存 (计数照样按原文分桶; 与门面同一个规则, localaccount.BoundCounterKey)。
//   - 一致性靠单条带条件的写与「写之后在同一个原子区间里读回」(SQLite 用 RETURNING, MySQL 用事务), 不用先读后写:
//     计数的自增、码的计次、会话的轮换并发时各自拿到自己那一次的结果。多个副本共用一个库是安全的。
//   - 会话的读写走同一个主库 (见 sessions.go 的说明)。
//   - 清理与吊销全部会话分批做 (每批 1000 行、独立提交), 中途出错时已做的不恢复, 重跑接着做。被数据库选成死锁的牺牲者
//     (1213) 时重来一次, 第二次还是死锁才报错。
//
// # MySQL / TiDB 的连接
//
// sql_mode 含 STRICT_TRANS_TABLES (两者的默认); TiDB 用悲观事务 (默认)。不要求 multiStatements 与 parseTime。
// 表上的 CHECK 约束在 TiDB 默认不生效 (tidb_enable_check_constraint), 长度靠列宽与严格模式。
// 宜设读时限 (readTimeout, 理由见 store/sqlstore 的包说明)。
package sqlstore
