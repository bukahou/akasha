// Package deadlock 数据库选中自己当死锁的牺牲者时重来一次。只用标准库: 库里现成的 database/sql 实现
// (localaccount/sqlstore 与 store/sqlstore) 共用, 它们都不引入 SQL 驱动。
package deadlock

import "reflect"

// mysqlDeadlock MySQL 与 TiDB 的 ER_LOCK_DEADLOCK: 引擎发现几个事务互相等, 选中一个整个回滚。另一方随即继续,
// 被选中的重来一次多半就成。
const mysqlDeadlock = 1213

// RetryOnce 跑 write; 它因死锁失败时再跑一次, 第二次的结果原样交回。
//
// 只用于「重来一次等于没失败过」的写: 一条自动提交的语句, 或从开事务到提交的整个闭包 —— 数据库报死锁时已把整个事务回滚,
// 只重跑事务里的一条语句是错的。
func RetryOnce(write func() error) error {
	err := write()
	if Is(err) {
		return write()
	}
	return err
}

// Is err 是不是死锁的牺牲者 (看错误号, 不看文字)。包着的、合并的错误都往里看。
func Is(err error) bool {
	if err == nil {
		return false
	}
	if n, ok := mysqlErrorNumber(err); ok {
		return n == mysqlDeadlock
	}
	switch w := err.(type) {
	case interface{ Unwrap() error }:
		return Is(w.Unwrap())
	case interface{ Unwrap() []error }:
		for _, e := range w.Unwrap() {
			if Is(e) {
				return true
			}
		}
	}
	return false
}

// mysqlErrorNumber 驱动的错误里的错误号。go-sql-driver/mysql (TiDB 用的也是它) 把错误号放在 *MySQLError 导出的字段
// Number (uint16) 上, 没有方法可以经接口取; 不引驱动就只能按字段读。别的错误 (没有这个字段) 返回 false。
func mysqlErrorNumber(err error) (uint64, bool) {
	v := reflect.ValueOf(err)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return 0, false
	}
	f := v.Elem().FieldByName("Number")
	if !f.IsValid() || f.Kind() != reflect.Uint16 {
		return 0, false
	}
	return f.Uint(), true
}
