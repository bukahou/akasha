package storage

import (
	"context"
	"database/sql"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/pkg/idp/store"
)

// 写的两种做法。被数据库选成死锁的牺牲者 (1213) 时整条语句或整个事务重来一次, 再失败就把错误交回去 ——
// 撤销没做成而报成功, 令牌就还能用。

// inTx 一个事务, 隔离级别是读已提交: 一致性靠写拿到的行锁, 不靠快照; 可重复读的间隙锁会让动不同用户的
// 两个事务也互相死锁。f 可能跑两次 (死锁之后重来), 它写的变量要在开头重置或只在成功时赋值。
func inTx(ctx context.Context, db *gorm.DB, f func(tx *gorm.DB) error) error {
	return store.RetryOnDeadlock(func() error {
		return db.WithContext(ctx).Transaction(f, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	})
}

// updateRows 一条 UPDATE (GORM 给它单独包一个事务), 返回受影响行数。
func updateRows(update func() *gorm.DB) (int64, error) {
	var n int64
	err := store.RetryOnDeadlock(func() error {
		res := update()
		n = res.RowsAffected
		return res.Error
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
