package store

import "github.com/bukahou/akasha/pkg/idp/internal/deadlock"

// RetryOnDeadlock 跑 write; 它被 MySQL / TiDB 选成死锁的牺牲者 (错误号 1213) 时再跑一次, 第二次的结果原样交回。
// 给自己实现 Records 的应用用 (库里的 sqlstore 已经这样做)。
//
// write 必须是能整个重来的写: 一条自动提交的语句, 或从开事务到提交的整个闭包 —— 数据库报死锁时已把整个事务回滚,
// 只重跑事务里的一条语句是错的。错误按 go-sql-driver/mysql 的 *MySQLError 认 (包着的也认), 不看文字。
func RetryOnDeadlock(write func() error) error { return deadlock.RetryOnce(write) }
